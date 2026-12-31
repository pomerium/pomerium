package controlplane

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/nullable"
)

func TestRouteSigningKeyJWKS(t *testing.T) {
	newKey := func() (string, string) {
		k, err := cryptutil.NewSigningKey()
		require.NoError(t, err)
		bs, err := cryptutil.EncodePrivateKey(k)
		require.NoError(t, err)
		jwks, err := cryptutil.PublicJWKsFromBytes(bs)
		require.NoError(t, err)
		return string(bs), jwks[0].KeyID
	}
	globalKey, globalID := newKey()
	wildcardKey, wildcardID := newKey()
	exactKey, exactID := newKey()

	to, err := config.ParseWeightedUrls("http://to.example.com")
	require.NoError(t, err)
	options := config.NewDefaultOptions()
	for _, r := range []struct{ from, key string }{
		{"https://*.example.com", wildcardKey},
		{"https://exact.example.com", exactKey},
		{"https://global.example.com", ""},
		{"https://mixed.example.com", exactKey},
		{"https://mixed.example.com", ""},
		{"tcp+https://tcp.example.com:22", ""},
		{"https://authenticate.example.com", exactKey},
	} {
		p := config.Policy{From: r.from, To: to}
		p.SigningKey = nullable.From(r.key)
		require.NoError(t, p.Validate())
		options.Policies = append(options.Policies, p)
	}

	h := jwksHandler(options, &url.URL{Host: "authenticate.example.com"}, []byte(globalKey))

	for host, want := range map[string][]string{
		"exact.example.com":     {exactID},
		"exact.example.com:443": {exactID},
		"global.example.com":    {globalID},
		"mixed.example.com":     {exactID, globalID},
		"other.example.com":     {wildcardID},
		"a.b.example.com":       {wildcardID},
		"example.com":           {globalID},
		"EXACT.example.com":     {exactID},
		"tcp.example.com":       {wildcardID},
		// other apps may get their keys from here, so no route can change them
		"authenticate.example.com": {globalID},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+host, nil))
		var jwks jose.JSONWebKeySet
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &jwks), host)
		var got []string
		for _, k := range jwks.Keys {
			got = append(got, k.KeyID)
		}
		assert.ElementsMatch(t, want, got, host)
	}
}
