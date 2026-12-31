package authenticateflow_test

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/nullable"
)

// A route with its own signing key signs with it and publishes only that key,
// while other routes keep using the global key.
func TestRouteSigningKey(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	env := testenv.New(t)
	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "user@example.com"}}))
	up := upstreams.HTTP(nil)
	up.Handle("/headers", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(r.Header)
	})
	addRoute := func(name, signingKey string) testenv.Route {
		return up.Route().From(env.SubdomainURL(name)).Policy(func(p *config.Policy) {
			p.AllowAnyAuthenticatedUser = true
			p.PassIdentityHeaders = new(true)
			p.SigningKey = nullable.From(signingKey)
		})
	}
	routes := map[jose.SignatureAlgorithm]testenv.Route{
		jose.ES256:   addRoute("global", ""),
		jose.MLDSA44: addRoute("mldsa", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))),
	}
	env.AddUpstream(up)
	env.Start()
	snippets.WaitStartupComplete(env)

	get := func(alg jose.SignatureAlgorithm, path string, headers map[string]string, dst any) {
		resp, err := up.Get(routes[alg], upstreams.AuthenticateAs("user@example.com"),
			upstreams.Path(path), upstreams.Headers(headers), upstreams.Context(context.WithoutCancel(t.Context())))
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, dst), string(b))
	}

	assertions := map[jose.SignatureAlgorithm]string{}
	for alg := range routes {
		var jwks jose.JSONWebKeySet
		get(alg, "/.well-known/pomerium/jwks.json", nil, &jwks)
		require.Len(t, jwks.Keys, 1)
		assert.Equal(t, string(alg), jwks.Keys[0].Algorithm)

		var headers http.Header
		get(alg, "/headers", nil, &headers)
		assertions[alg] = headers.Get("X-Pomerium-Jwt-Assertion")
		token, err := jwt.ParseSigned(assertions[alg], cryptutil.SigningKeyAlgorithms)
		require.NoError(t, err)
		var claims jwt.Claims
		assert.NoError(t, token.Claims(&jwks, &claims))
	}

	// other routes don't trust a route's own key, so whoever edits one route
	// can't vouch for users on another
	var headers http.Header
	get(jose.ES256, "/headers", map[string]string{"X-Pomerium-Jwt-Assertion": assertions[jose.MLDSA44]}, &headers)
	assert.Empty(t, headers.Get("X-Pomerium-Jwt-Assertion-For"))
	get(jose.MLDSA44, "/headers", map[string]string{"X-Pomerium-Jwt-Assertion": assertions[jose.ES256]}, &headers)
	assert.Equal(t, assertions[jose.ES256], headers.Get("X-Pomerium-Jwt-Assertion-For"))
}
