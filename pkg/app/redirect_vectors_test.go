package app

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// redirectVectors is testdata/redirect_uris.json, shared verbatim with the
// accounts SDK: both must give the same answer for every case.
type redirectVectors struct {
	Accept    []string `json:"accept"`
	Refuse    []string `json:"refuse"`
	Generated []struct {
		Name   string `json:"name"`
		Build  string `json:"build"`
		Expect string `json:"expect"`
	} `json:"generated"`
}

// buildVector builds a generated case in Go. The build expressions are a
// fixed set of the form  "lit" + ("x" * n + ".") * k + "x" * n + "lit".
func buildVector(t *testing.T, name string) string {
	t.Helper()
	const w = "\"https://\" + (\"a\" * 63 + \".\") * 3 + \"a\" * "
	switch {
	case name == "\"https://fleet.example/\" + \"a\" * 491":
		return "https://fleet.example/" + strings.Repeat("a", 491)
	case name == "\"https://fleet.example/\" + \"a\" * 490":
		return "https://fleet.example/" + strings.Repeat("a", 490)
	case strings.HasPrefix(name, w) && strings.HasSuffix(name, " + \"/\""):
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(name, w), " + \"/\""))
		require.NoError(t, err)
		return "https://" + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", n) + "/"
	}
	t.Fatalf("unknown build expression %s", name)
	return ""
}

func TestValidateRedirectURI_SharedVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/redirect_uris.json")
	require.NoError(t, err)
	var v redirectVectors
	require.NoError(t, json.Unmarshal(raw, &v))
	require.NotEmpty(t, v.Accept)
	require.NotEmpty(t, v.Refuse)
	require.NotEmpty(t, v.Generated)

	for _, u := range v.Accept {
		t.Run(fmt.Sprintf("accept %q", u), func(t *testing.T) { assert.NoError(t, ValidateRedirectURI(u)) })
	}
	for _, u := range v.Refuse {
		t.Run(fmt.Sprintf("refuse %q", u), func(t *testing.T) { assert.Error(t, ValidateRedirectURI(u)) })
	}
	for _, g := range v.Generated {
		t.Run(g.Name, func(t *testing.T) {
			err := ValidateRedirectURI(buildVector(t, g.Build))
			switch g.Expect {
			case "accept":
				assert.NoError(t, err)
			case "refuse":
				assert.Error(t, err)
			default:
				t.Fatalf("unknown expect %q", g.Expect)
			}
		})
	}
}
