package e2e

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	mcphandler "github.com/pomerium/pomerium/internal/mcp"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpauthsec"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpsec"
	"github.com/pomerium/pomerium/internal/mcp/spec/oauth21"
	"github.com/pomerium/pomerium/internal/mcp/spec/rfc7591"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/internal/testutil/spectest"
	"github.com/pomerium/pomerium/pkg/cryptutil"
)

var (
	consentAuthReqIDRE = regexp.MustCompile(`name="auth_req_id" value="([^"]*)"`)
	consentRowRE       = regexp.MustCompile(`<th scope="row">([^<]*)</th>\s*<td>([^<]*)</td>`)
)

// consentPage is the content of the MCP consent page.
type consentPage struct {
	authReqID string
	rows      map[string]string
}

// requireConsentPage returns the content of the MCP consent page that resp holds.
func requireConsentPage(t *testing.T, resp *http.Response) consentPage {
	t.Helper()
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"expected the MCP consent page, got a redirect to %q", resp.Header.Get("Location"))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	m := consentAuthReqIDRE.FindSubmatch(body)
	require.NotNil(t, m, "expected the MCP consent page")
	page := consentPage{authReqID: html.UnescapeString(string(m[1])), rows: map[string]string{}}
	for _, row := range consentRowRE.FindAllSubmatch(body, -1) {
		page.rows[string(row[1])] = html.UnescapeString(string(row[2]))
	}
	return page
}

// postConsent submits the consent form of the page at pageURL.
func postConsent(t *testing.T, client *http.Client, pageURL *url.URL, authReqID string, approve bool) *http.Response {
	t.Helper()
	form := url.Values{"auth_req_id": {authReqID}, "confirm": {strconv.FormatBool(approve)}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		pageURL.String(), strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { res.Body.Close() })
	return res
}

// submitConsent answers the consent page that resp holds, and returns the response.
func submitConsent(t *testing.T, client *http.Client, resp *http.Response, approve bool) *http.Response {
	t.Helper()
	page := requireConsentPage(t, resp)
	return postConsent(t, client, resp.Request.URL, page.authReqID, approve)
}

func TestMCPAuthorizeConsent(t *testing.T) {
	env := testenv.New(t)
	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		enableMCP(cfg, true)
	}))
	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "user@example.com"}}))

	var upstreamAuthorizations atomic.Int32
	asUpstream := upstreams.HTTP(nil, upstreams.WithDisplayName("Third-Party AS"))
	asUpstream.Handle("/authorize", func(w http.ResponseWriter, r *http.Request) {
		upstreamAuthorizations.Add(1)
		q := url.Values{"code": {"upstream-code"}, "state": {r.URL.Query().Get("state")}}
		http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?"+q.Encode(), http.StatusFound)
	})
	asUpstream.Handle("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "upstream-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	})
	asRoute := asUpstream.Route().
		From(env.SubdomainURL("mcp-consent-as")).
		PPL(`- allow:
    or:
      - accept: true`)
	env.AddUpstream(asUpstream)

	serverUpstream := upstreams.HTTP(nil, upstreams.WithDisplayName("MCP Server"))
	serverUpstream.Handle("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	serverRoute := serverUpstream.Route().
		From(env.SubdomainURL("mcp-consent")).
		Policy(func(p *config.Policy) {
			p.AllowedDomains = []string{"example.com"}
			p.MCP = &config.MCP{Server: &config.MCPServer{
				UpstreamOAuth2: &config.UpstreamOAuth2{
					ClientID:     "static-client-id",
					ClientSecret: "static-client-secret",
					Endpoint: config.OAuth2Endpoint{
						AuthURL:  asRoute.URL().Value() + "/authorize",
						TokenURL: asRoute.URL().Value() + "/token",
					},
				},
			}}
		})
	env.AddUpstream(serverUpstream)

	env.Start()
	snippets.WaitStartupComplete(env)

	ctx := env.Context()
	const (
		redirectURIA = "https://client-a.example/callback"
		redirectURIB = "https://client-b.example/callback"
	)

	browser := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
	browser.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), redirectURIA) || strings.HasPrefix(req.URL.String(), redirectURIB) {
			return http.ErrUseLastResponse
		}
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		serverRoute.URL().Value()+mcphandler.WellKnownAuthorizationServerEndpoint, nil)
	require.NoError(t, err)
	resp, err := browser.Do(req)
	require.NoError(t, err)
	var asMetadata mcphandler.AuthorizationServerMetadata
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&asMetadata))
	resp.Body.Close()

	newClient := func() *http.Client { return browser }
	clientA, _ := newDCRRegistrar(ctx, &asMetadata, newClient, redirectURIA)(t, "none")
	clientB, _ := newDCRRegistrar(ctx, &asMetadata, newClient, redirectURIB)(t, "none")

	authorize := func(t *testing.T, clientID, redirectURI string) *http.Response {
		t.Helper()
		params := url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {redirectURI},
			"state":                 {"client-state"},
			"code_challenge":        {generateS256Challenge(cryptutil.NewRandomStringN(64))},
			"code_challenge_method": {"S256"},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			asMetadata.AuthorizationEndpoint+"?"+params.Encode(), nil)
		require.NoError(t, err)
		resp, err := upstreams.AuthenticateFlow(ctx, browser, req, "user@example.com", true)
		require.NoError(t, err)
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	requireCode := func(t *testing.T, resp *http.Response, redirectURI string) {
		t.Helper()
		require.Equal(t, http.StatusFound, resp.StatusCode)
		location := resp.Header.Get("Location")
		require.True(t, strings.HasPrefix(location, redirectURI), "unexpected redirect to %q", location)
		code, state, _ := parseCallbackParams(t, location)
		assert.NotEmpty(t, code)
		assert.Equal(t, "client-state", state)
	}

	t.Run("unapproved client gets the consent page", func(t *testing.T) {
		spectest.Covers(t,
			mcpauthsec.ProxyServersStaticObtainUser,
			oauth21.ASNotProcessAuthorizationRequests,
			oauth21.ASPreventClickjackingAttacks,
			oauth21.ASContentSecurityPolicyLevel2,
			mcpauthsec.ASClearlyDisplayRedirectURI,
			oauth21.ASEmployMeansValidateClients,
			oauth21.ASTakePrecautionsPreventThreats,
			oauth21.ASOnlyAutomaticallyRedirectUser,
			mcpsec.ProxyServersCheckRegistryBefore,
			mcpsec.ConsentPageClearlyIdentify,
			mcpsec.ConsentPageShowRegisteredRedirect,
			mcpsec.ConsentPagePreventIframingViaFrame,
			rfc7591.ASTakeStepsMitigateRiskLooking,
		)
		resp := authorize(t, clientA, redirectURIA)
		page := requireConsentPage(t, resp)

		assert.Equal(t, "Matrix Test Client", page.rows["Client"])
		assert.Equal(t, redirectURIA, page.rows["Redirects to"])
		assert.Contains(t, resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'")
		assert.Zero(t, upstreamAuthorizations.Load(),
			"third-party authorization must not start before the consent")
	})

	t.Run("approval issues a code", func(t *testing.T) {
		resp := submitConsent(t, browser, authorize(t, clientA, redirectURIA), true)
		requireCode(t, resp, redirectURIA)
		assert.EqualValues(t, 1, upstreamAuthorizations.Load())
	})

	t.Run("approval is remembered for the client", func(t *testing.T) {
		spectest.Covers(t, mcpsec.ProxyServersMaintainRegistry)
		requireCode(t, authorize(t, clientA, redirectURIA), redirectURIA)
	})

	t.Run("approval does not carry over to another client", func(t *testing.T) {
		spectest.Covers(t, mcpsec.ProxyServersMaintainRegistry, mcpsec.ProxyServersCheckRegistryBefore)
		page := requireConsentPage(t, authorize(t, clientB, redirectURIB))
		assert.Equal(t, redirectURIB, page.rows["Redirects to"])
	})

	t.Run("denial returns access_denied and is not remembered", func(t *testing.T) {
		spectest.Covers(t,
			oauth21.ResourceOwnerDeniesAccessRequest,
			oauth21.ErrorSingleASCIIErrorCodeInAuthorizationResponse,
			oauth21.ErrorNotCharactersOutsideSetInAuthorizationResponse,
			oauth21.AccessDenied,
			oauth21.StateStatePresentClientInErrorResponse,
		)
		resp := submitConsent(t, browser, authorize(t, clientB, redirectURIB), false)
		require.Equal(t, http.StatusFound, resp.StatusCode)
		location, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "client-b.example", location.Host)
		assert.Equal(t, "access_denied", location.Query().Get("error"))
		assert.Equal(t, "client-state", location.Query().Get("state"))
		assert.Empty(t, location.Query().Get("code"))

		requireConsentPage(t, authorize(t, clientB, redirectURIB))
	})

	t.Run("consent form without a valid request id is rejected", func(t *testing.T) {
		spectest.Covers(t, mcpsec.ConsentPageImplementCSRFProtection)
		resp := authorize(t, clientB, redirectURIB)
		requireConsentPage(t, resp)

		res := postConsent(t, browser, resp.Request.URL, "00000000-0000-0000-0000-000000000000", true)
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)

		requireConsentPage(t, authorize(t, clientB, redirectURIB))
	})
}
