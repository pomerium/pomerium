package envoyconfig_test

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
)

func TestCleanUpstreamCookieWhitespace(t *testing.T) {
	env := testenv.New(t)
	env.Add(scenarios.NewIDP([]*scenarios.User{
		{Email: "user@example.com"},
	}))

	up := upstreams.HTTP(nil, upstreams.WithDisplayName("CookieEcho"))
	up.Handle("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Header.Values("Cookie"))
	})

	route := up.Route().
		From(env.SubdomainURL("cookie-echo")).
		Policy(func(p *config.Policy) {
			p.AllowAnyAuthenticatedUser = true
		})

	env.AddUpstream(up)
	env.Start()
	snippets.WaitStartupComplete(env)

	ctx := env.Context()
	routeURL := route.URL().Value()

	loginClient := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
	loginReq, err := http.NewRequestWithContext(ctx, http.MethodGet, routeURL+"/echo", nil)
	require.NoError(t, err)
	loginResp, err := upstreams.AuthenticateFlow(ctx, loginClient, loginReq, "user@example.com", true)
	require.NoError(t, err)
	require.NoError(t, loginResp.Body.Close())
	require.Equal(t, http.StatusOK, loginResp.StatusCode)

	parsedRouteURL, err := url.Parse(routeURL)
	require.NoError(t, err)
	var sessionCookie string
	for _, c := range loginClient.Jar.Cookies(parsedRouteURL) {
		if c.Name == "_pomerium" {
			sessionCookie = c.Value
			break
		}
	}
	require.NotEmpty(t, sessionCookie)

	newClient := func(useHTTP2 bool) *http.Client {
		c := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
		c.Jar = nil
		c.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		base := c.Transport.(*upstreams.Transport).Base
		base.ForceAttemptHTTP2 = useHTTP2
		if !useHTTP2 {
			base.TLSNextProto = make(map[string]func(authority string, c *tls.Conn) http.RoundTripper)
		}
		return c
	}

	assertStripped := func(t *testing.T, client *http.Client, wantMajor int, cookies, wantKeep []string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, routeURL+"/echo", nil)
		require.NoError(t, err)
		for _, c := range cookies {
			req.Header.Add("Cookie", c)
		}

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()

		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, wantMajor, resp.ProtoMajor)

		var upstreamCookies []string
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&upstreamCookies))
		joined := strings.Join(upstreamCookies, "; ")

		assert.NotContains(t, joined, "_pomerium=")
		assert.NotContains(t, joined, sessionCookie)
		for _, want := range wantKeep {
			assert.Contains(t, joined, want)
		}
	}

	singleHeaderCases := []struct {
		name     string
		cookie   string
		wantKeep []string
	}{
		{
			name:     "space separator",
			cookie:   "app=1; _pomerium=" + sessionCookie,
			wantKeep: []string{"app=1"},
		},
		{
			name:     "tab separator",
			cookie:   "app=1;\t_pomerium=" + sessionCookie,
			wantKeep: []string{"app=1"},
		},
		{
			name:   "leading tab only",
			cookie: "\t_pomerium=" + sessionCookie,
		},
		{
			name:     "similarly prefixed cookie",
			cookie:   "app=1;\t_pomerium_other=keep;\t_pomerium=" + sessionCookie,
			wantKeep: []string{"app=1", "_pomerium_other=keep"},
		},
	}

	for _, proto := range []struct {
		name      string
		useHTTP2  bool
		wantMajor int
	}{
		{name: "http1", useHTTP2: false, wantMajor: 1},
		{name: "http2", useHTTP2: true, wantMajor: 2},
	} {
		t.Run(proto.name, func(t *testing.T) {
			client := newClient(proto.useHTTP2)
			for _, tc := range singleHeaderCases {
				t.Run(tc.name, func(t *testing.T) {
					assertStripped(t, client, proto.wantMajor, []string{tc.cookie}, tc.wantKeep)
				})
			}
		})
	}

	t.Run("http2/multiple cookie headers with tab", func(t *testing.T) {
		assertStripped(t, newClient(true), 2,
			[]string{"app=1", "\t_pomerium=" + sessionCookie},
			[]string{"app=1"},
		)
	})
}
