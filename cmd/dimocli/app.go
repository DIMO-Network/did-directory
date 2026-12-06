package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/DIMO-Network/did-directory/internal/did"
	"github.com/DIMO-Network/did-directory/pkg/app"
	"github.com/DIMO-Network/did-directory/pkg/client"
)

// appServices is the services map of a profile: dimo_app for the name and
// dimo_redirect_1 to _n for the redirect URIs, in order.
func appServices(name string, redirects []string) map[string]did.Service {
	out := map[string]did.Service{app.ServiceID: {Type: app.ServiceType, Endpoint: name}}
	for i, uri := range redirects {
		out[app.RedirectServiceID(i+1)] = did.Service{Type: app.RedirectServiceType, Endpoint: uri}
	}
	return out
}

// checkProfile runs the directory's rules on services before anything is
// signed, so a bad flag fails here with the same message the directory gives.
func checkProfile(services map[string]did.Service, controlled bool) error {
	ids := make([]string, 0, len(services))
	for id := range services {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	list := make([]app.Service, 0, len(ids))
	for _, id := range ids {
		list = append(list, app.Service{ID: id, Type: services[id].Type, Endpoint: services[id].Endpoint})
	}
	return app.ValidateServices(list, controlled)
}

// buildAppCreate is the options of dimocli create for an app: an ordinary
// uncontrolled DID (a #signing key, which /exchange client assertions use)
// whose services are the profile.
func buildAppCreate(name string, redirects []string) (createOptions, error) {
	if name == "" {
		return createOptions{}, errors.New("--name is required")
	}
	services := appServices(name, redirects)
	if err := checkProfile(services, false); err != nil {
		return createOptions{}, err
	}
	return createOptions{Services: services}, nil
}

// buildAppSet is a plc update of current (at prevCID) that replaces the
// profile and keeps every other service, the verification methods, the
// rotation keys and the aliases. A nil name keeps the current name; no
// redirects keeps the current ones.
func buildAppSet(current *did.Operation, prevCID string, name *string, redirects []string) (*did.UnsignedOperation, error) {
	if current.IsControlled() {
		return nil, errors.New("a controlled DID cannot carry an app profile")
	}
	services := make(map[string]did.Service, len(current.Services)+len(redirects))
	var currentRedirects []string
	for id, s := range current.Services {
		if id == app.ServiceID || app.IsRedirectServiceID(id) {
			continue
		}
		services[id] = s
	}
	for n := 1; n <= app.MaxRedirectURIs; n++ {
		if s, ok := current.Services[app.RedirectServiceID(n)]; ok {
			currentRedirects = append(currentRedirects, s.Endpoint)
		}
	}
	newName := ""
	if cur, ok := current.Services[app.ServiceID]; ok {
		newName = cur.Endpoint
	}
	if name != nil {
		newName = *name
	}
	if newName == "" {
		return nil, errors.New("--name is required: this DID has no app profile yet")
	}
	if len(redirects) == 0 {
		redirects = currentRedirects
	}
	for id, s := range appServices(newName, redirects) {
		services[id] = s
	}
	if err := checkProfile(services, false); err != nil {
		return nil, err
	}
	return &did.UnsignedOperation{
		Type:                did.OpTypeCreate,
		RotationKeys:        current.RotationKeys,
		VerificationMethods: current.VerificationMethods,
		AlsoKnownAs:         current.AlsoKnownAs,
		Services:            services,
		ControlCommitment:   current.ControlCommitment,
		Prev:                &prevCID,
	}, nil
}

// executeAppSet publishes the plc update buildAppSet makes for didStr.
func executeAppSet(ctx context.Context, c *client.Client, tk *turnkeyFlags, didStr string, name *string, redirects []string, out io.Writer) error {
	prevCID, current, err := getLatestCIDAndOp(ctx, c, didStr)
	if err != nil {
		return fmt.Errorf("getting latest state: %w", err)
	}
	unsigned, err := buildAppSet(current, prevCID, name, redirects)
	if err != nil {
		return err
	}
	signer, err := resolveSigner(ctx, tk, didStr, current, purposeUpdate)
	if err != nil {
		return err
	}
	op, err := signOpWith(ctx, signer, unsigned)
	if err != nil {
		return err
	}
	resp, err := c.Submit(ctx, didStr, op)
	if err != nil {
		return fmt.Errorf("submitting update: %w", err)
	}
	fmt.Fprintf(out, "App profile updated: %s\n", resp.DID)
	fmt.Fprintf(out, "CID: %s\n", resp.CID)
	printProfile(out, unsigned.Services)
	return nil
}

func printProfile(out io.Writer, services map[string]did.Service) {
	fmt.Fprintf(out, "Name (#%s): %s\n", app.ServiceID, services[app.ServiceID].Endpoint)
	for n := 1; n <= app.MaxRedirectURIs; n++ {
		if s, ok := services[app.RedirectServiceID(n)]; ok {
			fmt.Fprintf(out, "Redirect (#%s): %s\n", app.RedirectServiceID(n), s.Endpoint)
		}
	}
}

// repeated collects a flag given more than once.
type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

func runApp(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: dimocli app create --name <name> --redirect <uri> [--redirect <uri>...]\n       dimocli app set <did> [--name <name>] [--redirect <uri>...]")
		os.Exit(1)
	}
	switch args[0] {
	case "create":
		runAppCreate(args[1:])
	case "set":
		runAppSet(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "Unknown app command: %s\n", args[0])
		os.Exit(1)
	}
}

func runAppCreate(args []string) {
	fs := flag.NewFlagSet("app create", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "directory server URL")
	name := fs.String("name", "", "the app's name (required)")
	var redirects repeated
	fs.Var(&redirects, "redirect", "a redirect URI; repeat for up to 10")
	fs.Parse(args)

	opts, err := buildAppCreate(*name, redirects)
	if err != nil {
		fatal(err)
	}
	signer, err := localRootFor(opts)
	if err != nil {
		fatal(err)
	}
	c := client.New(*server)
	c.SetVerbose(isVerbose())
	if _, err := executeCreate(context.Background(), c, opts, signer, os.Stdout); err != nil {
		fatal(err)
	}
	printProfile(os.Stdout, opts.Services)
}

func runAppSet(args []string) {
	// The DID comes first, as in the usage line; flags follow.
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "Error: dimocli app set <did> [--name <name>] [--redirect <uri>...]")
		os.Exit(1)
	}
	didStr := args[0]
	fs := flag.NewFlagSet("app set", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "directory server URL")
	var name *string
	fs.Func("name", "the app's name (kept when omitted)", func(v string) error { name = &v; return nil })
	var redirects repeated
	fs.Var(&redirects, "redirect", "a redirect URI; given at least once, the redirects become exactly these")
	tk := bindTurnkeyFlags(fs)
	fs.Parse(args[1:])
	if err := tk.validate(); err != nil {
		fatal(err)
	}

	c := client.New(*server)
	c.SetVerbose(isVerbose())
	if err := executeAppSet(context.Background(), c, tk, didStr, name, redirects, os.Stdout); err != nil {
		fatal(err)
	}
}
