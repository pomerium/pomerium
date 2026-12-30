package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	mcphandler "github.com/pomerium/pomerium/internal/mcp"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpauth"
	"github.com/pomerium/pomerium/internal/mcp/spec/oauth21"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/internal/testutil/spectest"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
)

func TestMCPAccessTokenHostBinding(t *testing.T) {
	env := testenv.New(t)
	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		enableMCP(cfg, true)
	}))
	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "user@example.com"}}))

	serverUpstream := upstreams.HTTP(nil, upstreams.WithDisplayName("MCP Server"))
	serverUpstream.Router().PathPrefix("/").HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "upstream")
	})
	mcpServer := func(p *config.Policy) {
		p.AllowedDomains = []string{"example.com"}
		p.MCP = &config.MCP{Server: &config.MCPServer{}}
	}
	routeA := serverUpstream.Route().From(env.SubdomainURL("mcp-host-a")).Policy(mcpServer)
	routeB := serverUpstream.Route().From(env.SubdomainURL("mcp-host-b")).Policy(mcpServer)
	env.AddUpstream(serverUpstream)

	clientUpstream := upstreams.HTTP(nil, upstreams.WithDisplayName("MCP Client"))
	clientUpstream.Handle("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("Authorization"))
	})
	clientRoute := clientUpstream.Route().From(env.SubdomainURL("mcp-host-client")).Policy(func(p *config.Policy) {
		p.AllowedDomains = []string{"example.com"}
		p.MCP = &config.MCP{Client: &config.MCPClient{}}
	})
	env.AddUpstream(clientUpstream)

	env.Start()
	snippets.WaitStartupComplete(env)

	ctx := env.Context()
	a, b := routeA.URL().Value(), routeB.URL().Value()

	const redirectURI = "http://localhost:8080/callback"
	verifier := cryptutil.NewRandomStringN(64)

	newClient := func() *http.Client {
		c := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
		c.Jar, _ = cookiejar.New(nil)
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return c
	}
	bearerClient := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
	bearerClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	clientID, _ := newDCRRegistrar(ctx, &mcphandler.AuthorizationServerMetadata{
		RegistrationEndpoint: a + mcphandler.DefaultPrefix + "/register",
	}, newClient, redirectURI)(t, "none")

	authorizeURL := func(origin string) string {
		return origin + endpoints.PathPomeriumMCPAuthorize + "?" + url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {redirectURI},
			"code_challenge":        {generateS256Challenge(verifier)},
			"code_challenge_method": {"S256"},
		}.Encode()
	}

	authorizationCode := func(t *testing.T, origin string) string {
		t.Helper()
		c := newClient()
		c.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
			if strings.HasPrefix(req.URL.String(), redirectURI) {
				return http.ErrUseLastResponse
			}
			return nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, authorizeURL(origin), nil)
		require.NoError(t, err)
		resp, err := upstreams.AuthenticateFlow(ctx, c, req, "user@example.com", false)
		require.NoError(t, err)
		defer resp.Body.Close()
		// Only the first authorization of the client at a host asks for consent.
		if resp.StatusCode == http.StatusOK {
			resp = submitConsent(t, c, resp, true)
		}
		code, _, _ := parseCallbackParams(t, resp.Header.Get("Location"))
		require.NotEmpty(t, code)
		return code
	}

	token := func(t *testing.T, origin string, form url.Values) (accessToken, refreshToken string) {
		t.Helper()
		form.Set("client_id", clientID)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			origin+mcphandler.DefaultPrefix+"/token", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := bearerClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var body struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		require.NotEmpty(t, body.AccessToken)
		require.NotEmpty(t, body.RefreshToken)
		return body.AccessToken, body.RefreshToken
	}

	codeGrant := func(code string) url.Values {
		return url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {redirectURI},
			"code_verifier": {verifier},
		}
	}

	refreshGrant := func(refreshToken string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	}

	get := func(t *testing.T, rawURL, accessToken string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+accessToken)
		resp, err := bearerClient.Do(req)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}

	statusByRoute := func(t *testing.T, accessToken string) map[string]int {
		t.Helper()
		return map[string]int{
			a: get(t, a, accessToken).StatusCode,
			b: get(t, b, accessToken).StatusCode,
		}
	}
	onlyA := map[string]int{a: http.StatusOK, b: http.StatusUnauthorized}

	for name, tokenOrigin := range map[string]string{"A": a, "B": b} {
		t.Run("grants redeemed at "+name, func(t *testing.T) {
			spectest.Covers(t,
				mcpauth.ServersValidateAccessTokensIssued,
				mcpauth.ServersNotAcceptTransitTokens,
				oauth21.ASIssueBearerTokensContainAudience,
				oauth21.RSRefuseServeRespectiveRequestInAccessTokenSecurity,
				oauth21.AccessTokensRestrictedRSPreferablyInAccessTokenSecurity,
				oauth21.RefreshTokensBoundScopeRSConsented,
			)
			accessToken, refreshToken := token(t, tokenOrigin, codeGrant(authorizationCode(t, a)))
			assert.Equal(t, onlyA, statusByRoute(t, accessToken))

			accessToken, _ = token(t, tokenOrigin, refreshGrant(refreshToken))
			assert.Equal(t, onlyA, statusByRoute(t, accessToken))
		})
	}

	t.Run("access token at another host's authorization endpoint", func(t *testing.T) {
		authorizationCode(t, b) // the user approves the client at B
		accessToken, _ := token(t, a, codeGrant(authorizationCode(t, a)))
		loc := get(t, authorizeURL(a), accessToken).Header.Get("Location")
		assert.True(t, strings.HasPrefix(loc, redirectURI), "redirected to %s", loc)
		loc = get(t, authorizeURL(b), accessToken).Header.Get("Location")
		assert.False(t, strings.HasPrefix(loc, redirectURI), "redirected to %s", loc)
	})

	t.Run("cross-host token", func(t *testing.T) {
		resp, err := clientUpstream.Get(clientRoute,
			upstreams.AuthenticateAs("user@example.com"),
			upstreams.ClientHook(func(c *http.Client) *http.Client {
				c.Jar, _ = cookiejar.New(nil)
				return c
			}))
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		crossHost, ok := strings.CutPrefix(string(body), "Bearer ")
		require.True(t, ok, "client route upstream received Authorization %q", body)

		assert.Equal(t, map[string]int{a: http.StatusOK, b: http.StatusOK}, statusByRoute(t, crossHost))
	})
}
