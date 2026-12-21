package authenticateflow_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/internal/testenv/values"
)

func newHTTPUpstream(
	env testenv.Environment, subdomain string,
) (upstreams.HTTPUpstream, testenv.Route) {
	up := upstreams.HTTP(nil)
	up.Handle("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "hello world") })
	route := up.Route().
		From(env.SubdomainURL(subdomain)).
		To(values.Bind(up.Addr(), func(addr string) string {
			// override the target protocol to use http://
			return fmt.Sprintf("http://%s", addr)
		})).
		Policy(func(p *config.Policy) { p.AllowAnyAuthenticatedUser = true })
	env.AddUpstream(up)
	return up, route
}

func TestDifferentAudiencesShareSession(t *testing.T) {
	// ENG-2977: routes with different idp_access_token_allowed_audiences but the
	// same IdP should share a session. Before the fix, different audiences caused
	// different provider hashes, which forced a re-login when navigating between
	// routes even though the underlying IdP session was the same.
	env := testenv.New(t)

	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "test@example.com"}}))

	aud1 := []string{"audience1", "audience2"}
	aud2 := []string{"audience3"}

	upstreamA, routeA := newHTTPUpstream(env, "aud-a")
	upstreamB, routeB := newHTTPUpstream(env, "aud-b")
	upstreamB2, routeB2 := newHTTPUpstream(env, "aud-b2")
	upstreamC, routeC := newHTTPUpstream(env, "aud-c")

	// Set different audiences on each route.
	routeA.Policy(func(p *config.Policy) {
		p.IDPAccessTokenAllowedAudiences = &aud1
	})
	routeB.Policy(func(p *config.Policy) {
		p.IDPAccessTokenAllowedAudiences = &aud2
	})

	// Link routes so that authenticating to A propagates session to B and B2.
	routeA.Policy(func(p *config.Policy) {
		p.DependsOn = []string{
			strings.TrimPrefix(routeB.URL().Value(), "https://"),
			strings.TrimPrefix(routeB2.URL().Value(), "https://"),
		}
	})

	env.Start()
	snippets.WaitStartupComplete(env)

	cj, err := cookiejar.New(nil)
	require.NoError(t, err)
	sharedClient := http.Client{Jar: cj}
	withSharedClient := upstreams.ClientHook(
		func(_ *http.Client) *http.Client { return &sharedClient })

	// Authenticate to route A (which has audience1).
	resp, err := upstreamA.Get(routeA, withSharedClient, upstreams.AuthenticateAs("test@example.com"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	io.ReadAll(resp.Body)
	resp.Body.Close()

	// Routes B and B2 should be accessible without re-login.
	sharedClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	for _, dep := range []struct {
		up    upstreams.HTTPUpstream
		route testenv.Route
	}{{upstreamB, routeB}, {upstreamB2, routeB2}} {
		resp, err = dep.up.Get(dep.route, withSharedClient)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode,
			"dependent route should not require re-login")
		io.ReadAll(resp.Body)
		resp.Body.Close()
	}

	// Route C is outside depends_on, so the session must not carry over to it.
	resp, err = upstreamC.Get(routeC, withSharedClient)
	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, resp.StatusCode,
		"route outside depends_on must still redirect to sign in")
	io.ReadAll(resp.Body)
	resp.Body.Close()
}
