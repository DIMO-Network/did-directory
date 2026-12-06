package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/did-directory/internal/did"
	"github.com/DIMO-Network/did-directory/internal/handlers"
	"github.com/DIMO-Network/did-directory/internal/store"
	"github.com/DIMO-Network/did-directory/pkg/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// realDirectory serves POST /:did and GET /:did/log/audit over the
// directory's own validator and an in-memory store, so what dimocli submits is
// checked by the rules the directory runs.
func realDirectory(t *testing.T) (*client.Client, store.Store) {
	t.Helper()
	st := store.NewMemoryStore()
	v := handlers.NewValidator(st, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")[0]
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost:
			var op did.Operation
			if err := json.NewDecoder(r.Body).Decode(&op); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			acc, err := v.CheckSubmission(r.Context(), d, &op, time.Now().UTC())
			if rej, ok := handlers.IsRejection(err); ok {
				w.WriteHeader(rej.Status)
				_ = json.NewEncoder(w).Encode(rej.Body)
				return
			}
			require.NoError(t, err)
			_, err = st.AppendAfter(r.Context(), d, acc.ExpectedHead, acc.CID, &op)
			require.NoError(t, err)
			_ = json.NewEncoder(w).Encode(map[string]string{"did": d, "cid": acc.CID})
		default:
			recs, err := st.GetLog(r.Context(), d)
			require.NoError(t, err)
			if len(recs) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(recs)
		}
	}))
	t.Cleanup(srv.Close)
	return client.New(srv.URL), st
}

func headOf(t *testing.T, st store.Store, d string) *did.Operation {
	t.Helper()
	rec, err := st.GetLatest(context.Background(), d)
	require.NoError(t, err)
	return &rec.Operation
}

func TestApp_CreateThenSet(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	c, st := realDirectory(t)
	ctx := context.Background()

	opts, err := buildAppCreate("Fleet Example", []string{"https://fleet.example/cb", "http://localhost:8787/cb"})
	require.NoError(t, err)
	signer, err := localRootFor(opts)
	require.NoError(t, err)
	var out bytes.Buffer
	d, err := executeCreate(ctx, c, opts, signer, &out)
	require.NoError(t, err)
	assert.Contains(t, out.String(), "Key stored at")

	op := headOf(t, st, d)
	assert.Equal(t, did.Service{Type: "DimoApp", Endpoint: "Fleet Example"}, op.Services["dimo_app"])
	assert.Equal(t, "https://fleet.example/cb", op.Services["dimo_redirect_1"].Endpoint)
	assert.Equal(t, "http://localhost:8787/cb", op.Services["dimo_redirect_2"].Endpoint)
	assert.Equal(t, signer.DIDKey(), op.VerificationMethods["signing"], "the #signing key /exchange assertions use")

	// An unrelated service and key an app already has stay through set.
	extra, err := signOpWith(ctx, signer, &did.UnsignedOperation{
		Type: did.OpTypeCreate, RotationKeys: op.RotationKeys,
		VerificationMethods: map[string]string{"signing": signer.DIDKey(), "wallet": signer.DIDKey()},
		AlsoKnownAs:         []string{"at://fleet.example"},
		Services: map[string]did.Service{
			"dimo_app": op.Services["dimo_app"], "dimo_redirect_1": op.Services["dimo_redirect_1"],
			"dimo_redirect_2": op.Services["dimo_redirect_2"],
			"storage":         {Type: "DimoStorageNode", Endpoint: "https://node7.dimo.zone"},
		},
		Prev: ptrTo(headCID(t, st, d)),
	})
	require.NoError(t, err)
	_, err = c.Submit(ctx, d, extra)
	require.NoError(t, err)

	// set: new name, one redirect replaces both.
	name := "Fleet Two"
	out.Reset()
	require.NoError(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, &name, []string{"https://two.example/cb"}, &out))
	op = headOf(t, st, d)
	assert.Equal(t, "Fleet Two", op.Services["dimo_app"].Endpoint)
	assert.Equal(t, "https://two.example/cb", op.Services["dimo_redirect_1"].Endpoint)
	assert.NotContains(t, op.Services, "dimo_redirect_2", "the redirects are replaced, not merged")
	assert.Equal(t, did.Service{Type: "DimoStorageNode", Endpoint: "https://node7.dimo.zone"}, op.Services["storage"])
	assert.Contains(t, op.VerificationMethods, "wallet")
	assert.Equal(t, []string{"at://fleet.example"}, op.AlsoKnownAs)

	// set with only --redirect keeps the name; with only --name keeps the redirects.
	require.NoError(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, nil, []string{"https://three.example/cb"}, &out))
	op = headOf(t, st, d)
	assert.Equal(t, "Fleet Two", op.Services["dimo_app"].Endpoint)
	assert.Equal(t, "https://three.example/cb", op.Services["dimo_redirect_1"].Endpoint)
	renamed := "Fleet Three"
	require.NoError(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, &renamed, nil, &out))
	op = headOf(t, st, d)
	assert.Equal(t, "Fleet Three", op.Services["dimo_app"].Endpoint)
	assert.Equal(t, "https://three.example/cb", op.Services["dimo_redirect_1"].Endpoint)

	// A refused set submits nothing.
	before := headCID(t, st, d)
	bad := "Fleet‮"
	assert.Error(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, &bad, nil, &out))
	assert.Error(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, nil, []string{"http://example.com/cb"}, &out))
	assert.Equal(t, before, headCID(t, st, d))
}

func TestApp_CreateRefusals(t *testing.T) {
	_, err := buildAppCreate("", []string{"https://fleet.example/cb"})
	assert.Error(t, err)
	_, err = buildAppCreate("Fleet", []string{"http://example.com/cb"})
	assert.Error(t, err)
	_, err = buildAppCreate("Fleet", []string{"https://fleet.example/cb#f"})
	assert.Error(t, err)
	_, err = buildAppCreate("Fleet", []string{"https://a.example", "https://a.example"})
	assert.Error(t, err)
	eleven := make([]string, 11)
	for i := range eleven {
		eleven[i] = "https://fleet.example/" + string(rune('a'+i))
	}
	_, err = buildAppCreate("Fleet", eleven)
	assert.Error(t, err)
	_, err = buildAppCreate("Fleet", nil)
	assert.NoError(t, err, "a name with no redirects is a valid profile")
}

func TestApp_SetRefusesAControlledDID(t *testing.T) {
	cm := "x"
	_, err := buildAppSet(&did.Operation{ControlCommitment: &cm}, "bafy", ptrTo("Fleet"), nil)
	assert.Error(t, err)
	_, err = buildAppSet(&did.Operation{Services: map[string]did.Service{}}, "bafy", nil, []string{"https://a.example"})
	assert.Error(t, err, "no profile and no --name")
}

func ptrTo[T any](v T) *T { return &v }

func headCID(t *testing.T, st store.Store, d string) string {
	t.Helper()
	rec, err := st.GetLatest(context.Background(), d)
	require.NoError(t, err)
	return rec.CID
}
