package app

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateAppName(t *testing.T) {
	ok := map[string]string{
		"plain":            "Fleet Example",
		"one character":    "A",
		"64 code points":   strings.Repeat("a", 64),
		"64 multibyte":     strings.Repeat("é", 64),
		"non-latin":        "Флот 車",
		"inner whitespace": "a  b",
		"emoji":            "Road 🚗",
	}
	for name, v := range ok {
		t.Run("accepts "+name, func(t *testing.T) { assert.NoError(t, ValidateAppName(v)) })
	}
	bad := map[string]string{
		"empty":               "",
		"65 code points":      strings.Repeat("a", 65),
		"leading space":       " Fleet",
		"trailing space":      "Fleet ",
		"trailing newline":    "Fleet\n",
		"trailing nbsp":       "Fleet ",
		"invalid utf-8":       "Fleet\xff",
		"bidi override":       "Fleet‮Example",
		"bidi isolate":        "Fleet⁦Example",
		"zero-width space":    "Fleet​Example",
		"zero-width joiner":   "Fleet‍Example",
		"byte order mark":     string(rune(0xFEFF)) + "Fleet",
		"NUL":                 "Fleet\x00",
		"tab inside":          "Fleet\tExample",
		"line separator":      "Fleet Example",
		"paragraph separator": "Fleet Example",
		"soft hyphen":         "Fleet­Example",
	}
	for name, v := range bad {
		t.Run("refuses "+name, func(t *testing.T) { assert.Error(t, ValidateAppName(v)) })
	}
}

func TestValidateRedirectURI(t *testing.T) {
	ok := []string{
		"https://fleet.example/cb",
		"https://fleet.example",
		"https://fleet.example:8443/a/b?x=1&y=2",
		"https://fleet.example/cb?next=%2Fhome",
		"http://localhost:8787/cb",
		"http://localhost/cb",
		"http://127.0.0.1:3000/cb",
		"http://127.0.0.1/cb",
		"http://[::1]:3000/cb",
		"http://[::1]/cb",
		"https://localhost/cb",
		"https://" + strings.Repeat("a", 512-len("https://")),
	}
	for _, v := range ok {
		t.Run("accepts "+v, func(t *testing.T) { assert.NoError(t, ValidateRedirectURI(v)) })
	}
	bad := map[string]string{
		"empty":                   "",
		"http on a public host":   "http://example.com/cb",
		"http on a lookalike":     "http://localhost.example.com/cb",
		"http on 127.0.0.2":       "http://127.0.0.2/cb",
		"http on 0.0.0.0":         "http://0.0.0.0/cb",
		"http on a localhost sub": "http://a.localhost/cb",
		"fragment":                "https://fleet.example/cb#frag",
		"empty fragment":          "https://fleet.example/cb#",
		"userinfo":                "https://user:pw@fleet.example/cb",
		"user only":               "https://user@fleet.example/cb",
		"empty userinfo":          "https://@fleet.example/cb",
		"userinfo disguise":       "https://fleet.example@evil.example/cb",
		"relative":                "/cb",
		"no scheme":               "fleet.example/cb",
		"no host":                 "https:///cb",
		"opaque":                  "https:fleet.example",
		"custom scheme":           "com.fleet.app://cb",
		"ftp":                     "ftp://fleet.example/cb",
		"javascript":              "javascript:alert(1)",
		"upper-case scheme":       "HTTPS://fleet.example/cb",
		"space":                   "https://fleet.example/a b",
		"newline":                 "https://fleet.example/cb\n",
		"backslash":               "https://fleet.example\\@evil.example/cb",
		"non-ascii":               "https://fleet.example/é",
		"513 bytes":               "https://" + strings.Repeat("a", 513-len("https://")),
		"bad port":                "https://fleet.example:abc/cb",
	}
	for name, v := range bad {
		t.Run("refuses "+name, func(t *testing.T) { assert.Error(t, ValidateRedirectURI(v), v) })
	}
}

func svc(id, typ, endpoint string) Service { return Service{ID: id, Type: typ, Endpoint: endpoint} }

func TestValidateServices(t *testing.T) {
	name := svc("dimo_app", "DimoApp", "Fleet Example")
	r1 := svc("dimo_redirect_1", "DimoRedirectUri", "https://fleet.example/cb")
	r2 := svc("dimo_redirect_2", "DimoRedirectUri", "http://localhost:8787/cb")
	other := svc("dimo_org_host", "DimoOrgHost", "https://orghost.example")

	assert.NoError(t, ValidateServices(nil, false))
	assert.NoError(t, ValidateServices([]Service{other}, false), "other services are not this package's business")
	assert.NoError(t, ValidateServices([]Service{name}, false), "a name with no redirects")
	assert.NoError(t, ValidateServices([]Service{name, r1, r2, other}, false))
	assert.NoError(t, ValidateServices([]Service{other}, true), "a controlled DID may carry other services")

	var ten []Service
	ten = append(ten, name)
	for i := 1; i <= 10; i++ {
		ten = append(ten, svc(fmt.Sprintf("dimo_redirect_%d", i), "DimoRedirectUri", fmt.Sprintf("https://fleet.example/%d", i)))
	}
	assert.NoError(t, ValidateServices(ten, false), "ten redirects")

	bad := map[string]struct {
		in         []Service
		controlled bool
	}{
		"app on a controlled DID":       {[]Service{name}, true},
		"redirect on a controlled DID":  {[]Service{name, r1}, true},
		"redirect alone on a car":       {[]Service{r1}, true},
		"redirect with no dimo_app":     {[]Service{r1}, false},
		"eleventh redirect":             {append(append([]Service{}, ten...), svc("dimo_redirect_11", "DimoRedirectUri", "https://fleet.example/11")), false},
		"redirect id zero":              {[]Service{name, svc("dimo_redirect_0", "DimoRedirectUri", "https://fleet.example/0")}, false},
		"redirect id with a zero":       {[]Service{name, svc("dimo_redirect_01", "DimoRedirectUri", "https://fleet.example/0")}, false},
		"duplicate endpoint":            {[]Service{name, r1, svc("dimo_redirect_2", "DimoRedirectUri", r1.Endpoint)}, false},
		"dimo_app with the wrong type":  {[]Service{svc("dimo_app", "DimoRedirectUri", "Fleet")}, false},
		"DimoApp under another id":      {[]Service{name, svc("other", "DimoApp", "Second")}, false},
		"redirect type under a bad id":  {[]Service{name, svc("callback", "DimoRedirectUri", "https://fleet.example/cb")}, false},
		"redirect id with another type": {[]Service{name, svc("dimo_redirect_3", "Other", "https://fleet.example/cb")}, false},
		"bad name":                      {[]Service{svc("dimo_app", "DimoApp", "Fleet‮")}, false},
		"empty name":                    {[]Service{svc("dimo_app", "DimoApp", "")}, false},
		"bad redirect":                  {[]Service{name, svc("dimo_redirect_1", "DimoRedirectUri", "http://example.com/cb")}, false},
	}
	for label, c := range bad {
		t.Run("refuses "+label, func(t *testing.T) { assert.Error(t, ValidateServices(c.in, c.controlled)) })
	}
}

func TestReadProfile(t *testing.T) {
	p, err := ReadProfile([]Service{svc("#dimo_org_host", "DimoOrgHost", "https://h.example")})
	require.NoError(t, err)
	assert.Nil(t, p, "no dimo_app means no profile")

	p, err = ReadProfile([]Service{
		svc("#dimo_redirect_2", "DimoRedirectUri", "http://localhost:8787/cb"),
		svc("#dimo_app", "DimoApp", "Fleet Example"),
		svc("#dimo_redirect_1", "DimoRedirectUri", "https://fleet.example/cb"),
	})
	require.NoError(t, err)
	assert.Equal(t, &Profile{Name: "Fleet Example", RedirectURIs: []string{"https://fleet.example/cb", "http://localhost:8787/cb"}}, p, "redirects in id order")

	p, err = ReadProfile([]Service{svc("dimo_app", "DimoApp", "Solo")})
	require.NoError(t, err)
	assert.Equal(t, &Profile{Name: "Solo", RedirectURIs: []string{}}, p)

	_, err = ReadProfile([]Service{svc("dimo_app", "DimoApp", " padded ")})
	assert.Error(t, err, "a present profile that breaks the rules is an error, not nil")
	_, err = ReadProfile([]Service{svc("dimo_app", "DimoApp", "A"), svc("dimo_redirect_1", "DimoRedirectUri", "http://example.com")})
	assert.Error(t, err)
}
