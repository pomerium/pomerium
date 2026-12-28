package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/pkg/endpoints"
)

func TestMCPUpstreamOAuthCallbackRequiresInitiatingUser(t *testing.T) {
	env := testenv.New(t)
	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		enableMCP(cfg, false)
	}))
	env.Add(scenarios.NewIDP([]*scenarios.User{
		{Email: "alice@example.com"},
		{Email: "bob@example.com"},
		{Email: "carol@example.com"},
	}))

	asServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "upstream-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	t.Cleanup(asServer.Close)

	upstream := upstreams.HTTP(nil)
	route := upstream.Route().
		From(env.SubdomainURL("mcp-callback-user")).
		Policy(func(p *config.Policy) {
			p.AllowedDomains = []string{"example.com"}
			p.MCP = &config.MCP{Server: &config.MCPServer{
				UpstreamOAuth2: &config.UpstreamOAuth2{
					ClientID: "client-id",
					Endpoint: config.OAuth2Endpoint{
						AuthURL:  asServer.URL + "/authorize",
						TokenURL: asServer.URL + "/token",
					},
				},
			}}
		})
	env.AddUpstream(upstream)

	env.Start()
	snippets.WaitStartupComplete(env)

	connected := route.URL().Value() + "/connected"
	connectURL := route.URL().Value() + endpoints.PathPomeriumMCPConnect +
		"?redirect_url=" + url.QueryEscape(connected)

	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	newBrowser := func(t *testing.T, email string) *http.Client {
		t.Helper()
		browser := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
		browser.Jar, _ = cookiejar.New(nil)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
			route.URL().Value()+endpoints.PathPomeriumMCPRoutes, nil)
		require.NoError(t, err)
		resp, err := upstreams.AuthenticateFlow(t.Context(), browser, req, email, true)
		require.NoError(t, err)
		resp.Body.Close()
		browser.CheckRedirect = noRedirect
		return browser
	}

	get := func(t *testing.T, browser *http.Client, rawURL string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
		require.NoError(t, err)
		req.Header.Set("Accept", "text/html")
		resp, err := browser.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}

	// returns the URL the upstream AS redirects to once the user approves
	startAuthorization := func(t *testing.T, browser *http.Client) string {
		t.Helper()
		resp := get(t, browser, connectURL)
		require.Equal(t, asServer.URL+"/authorize", locationWithoutQuery(t, resp))
		authURL, err := resp.Location()
		require.NoError(t, err)
		callback, err := url.Parse(authURL.Query().Get("redirect_uri"))
		require.NoError(t, err)
		callback.RawQuery = url.Values{
			"code":  {"upstream-code"},
			"state": {authURL.Query().Get("state")},
		}.Encode()
		return callback.String()
	}

	t.Run("initiating user", func(t *testing.T) {
		carol := newBrowser(t, "carol@example.com")

		resp := get(t, carol, startAuthorization(t, carol))

		assert.Equal(t, http.StatusFound, resp.StatusCode)
		assert.Equal(t, connected, resp.Header.Get("Location"))
		resp = get(t, carol, connectURL)
		assert.Equal(t, connected, resp.Header.Get("Location"), "carol has no upstream token")
	})

	t.Run("another user", func(t *testing.T) {
		alice := newBrowser(t, "alice@example.com")
		bob := newBrowser(t, "bob@example.com")
		callback := startAuthorization(t, alice)

		resp := get(t, bob, callback)

		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
		resp = get(t, alice, callback)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "state is still valid")
		resp = get(t, alice, connectURL)
		assert.Equal(t, asServer.URL+"/authorize", locationWithoutQuery(t, resp), "alice has an upstream token")
	})

	t.Run("no session", func(t *testing.T) {
		bob := newBrowser(t, "bob@example.com")
		anonymous := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
		anonymous.CheckRedirect = noRedirect

		resp := get(t, anonymous, startAuthorization(t, bob))

		require.Equal(t, http.StatusFound, resp.StatusCode)
		signIn, err := resp.Location()
		require.NoError(t, err)
		assert.Equal(t, endpoints.PathPomeriumSignIn, signIn.Path)
		resp = get(t, bob, connectURL)
		assert.Equal(t, asServer.URL+"/authorize", locationWithoutQuery(t, resp), "bob has an upstream token")
	})
}
