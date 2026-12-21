package authenticateflow_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/nullable"
)

func newHTTPUpstream(
	env testenv.Environment, subdomain string,
) (upstreams.HTTPUpstream, testenv.Route) {
	up := upstreams.HTTP(nil)
	up.Handle("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "hello world") })
	route := up.Route().
		From(env.SubdomainURL(subdomain)).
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
	upstreamC, routeC := newHTTPUpstream(env, "aud-c")

	// Set different audiences on each route.
	routeA.Policy(func(p *config.Policy) {
		p.IDPAccessTokenAllowedAudiences = &aud1
	})
	routeB.Policy(func(p *config.Policy) {
		p.IDPAccessTokenAllowedAudiences = &aud2
	})

	// Link routes so that authenticating to A propagates session to B.
	routeA.Policy(func(p *config.Policy) {
		p.DependsOn = []string{
			strings.TrimPrefix(routeB.URL().Value(), "https://"),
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

	// Route B (audience2) should be accessible without re-login because both
	// routes share the same IdP — audiences should not affect provider identity.
	sharedClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err = upstreamB.Get(routeB, withSharedClient)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode,
		"route with different audiences but same IdP should not require re-login")
	io.ReadAll(resp.Body)
	resp.Body.Close()

	// Route C is outside depends_on, so the session must not carry over to it.
	resp, err = upstreamC.Get(routeC, withSharedClient)
	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, resp.StatusCode,
		"route outside depends_on must still redirect to sign in")
	io.ReadAll(resp.Body)
	resp.Body.Close()
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRouteSessions verifies session isolation under stateless vs stateful
// authenticate flows, authenticate-domain cookie inventory, and HTTP/3 sign-in.
func TestRouteSessions(t *testing.T) {
	sessionCookieJTI := func(t *testing.T, jar http.CookieJar, rawURL string) string {
		t.Helper()
		u, err := url.Parse(rawURL)
		require.NoError(t, err)
		for _, c := range jar.Cookies(u) {
			if c.Name == "_pomerium" {
				var claims jwt.Claims
				require.NoError(t, cryptutil.UnverifiedClaims(c.Value, []jose.SignatureAlgorithm{jose.HS256}, &claims))
				require.NotEmpty(t, claims.ID)
				return claims.ID
			}
		}
		t.Fatalf("no _pomerium session cookie for %s", rawURL)
		return ""
	}

	for _, tc := range []struct {
		name  string
		flow  string
		http3 bool
	}{
		{"stateful", "stateful", false},
		{"stateless", "stateless", false},
		{"stateful_http3", "stateful", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.http3 && runtime.GOMAXPROCS(0) < 2 {
				t.Skip("HTTP/3 requires GOMAXPROCS > 1 for QUIC workers")
			}
			t.Setenv("DEBUG_FORCE_AUTHENTICATE_FLOW", tc.flow)
			env := testenv.New(t)
			if tc.flow == "stateless" {
				// Stateless flow fetches HPKE public key via otelhttp using the
				// global tracer provider; avoid testenv's panicTracer.
				prev := otel.GetTracerProvider()
				otel.SetTracerProvider(noop.NewTracerProvider())
				t.Cleanup(func() { otel.SetTracerProvider(prev) })
			}
			if tc.http3 {
				env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
					cfg.Options.CodecType = nullable.From(configpb.CodecType_CODEC_TYPE_HTTP3)
				}))
			}
			env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "user1@dogs.test"}}))

			up1, route1 := newHTTPUpstream(env, "sess-a")
			up2, route2 := newHTTPUpstream(env, "sess-b")
			env.Start()
			snippets.WaitStartupComplete(env)

			cj, err := cookiejar.New(nil)
			require.NoError(t, err)
			shared := http.Client{Jar: cj}
			var h3rt *http3.Transport
			if tc.http3 {
				proxyPort := strconv.Itoa(env.Ports().ProxyHTTP.Value())
				proxyUDP, err := net.ResolveUDPAddr("udp", net.JoinHostPort(env.Host(), proxyPort))
				require.NoError(t, err)
				h3rt = &http3.Transport{
					TLSClientConfig: &tls.Config{RootCAs: env.ServerCAs(), NextProtos: []string{http3.NextProtoH3}},
					QUICConfig:      &quic.Config{HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 10 * time.Second},
					Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
						udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
						if err != nil {
							return nil, err
						}
						return quic.Dial(ctx, udpConn, proxyUDP, tlsCfg, cfg)
					},
				}
				t.Cleanup(func() { _ = h3rt.Close() })
			}
			hook := upstreams.ClientHook(func(c *http.Client) *http.Client {
				if h3rt != nil {
					proxyPort := strconv.Itoa(env.Ports().ProxyHTTP.Value())
					shared.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
						if r.URL.Port() == proxyPort {
							return h3rt.RoundTrip(r)
						}
						return c.Transport.RoundTrip(r)
					})
				} else {
					shared.Transport = c.Transport
				}
				return &shared
			})

			resp, err := up1.Get(route1, hook, upstreams.AuthenticateAs("user1@dogs.test"))
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			if tc.http3 {
				assert.Equal(t, "HTTP/3.0", resp.Proto)
			}
			resp.Body.Close()

			// Visiting a second route reuses the authenticate session without
			// re-entering credentials, redirecting through authenticate as needed.
			resp, err = up2.Get(route2, hook)
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			if tc.http3 {
				assert.Equal(t, "HTTP/3.0", resp.Proto)
			}
			resp.Body.Close()

			jti1 := sessionCookieJTI(t, cj, route1.URL().Value())
			jti2 := sessionCookieJTI(t, cj, route2.URL().Value())
			if tc.flow == "stateless" {
				assert.NotEqual(t, jti1, jti2, "stateless flow must issue distinct session IDs per route")
			} else {
				assert.Equal(t, jti1, jti2, "stateful flow must share one session ID across routes")
				authURL, err := url.Parse(env.AuthenticateURL().Value())
				require.NoError(t, err)
				var names []string
				for _, c := range cj.Cookies(authURL) {
					names = append(names, c.Name)
				}
				assert.ElementsMatch(t, []string{"_pomerium_authenticate", "_pomerium_csrf"}, names)
			}
		})
	}
}

// TestProgrammaticAPILogin exercises the /.pomerium/api/v1/login programmatic
// sign-in flow end-to-end through Envoy and Authenticate for both an allowed
// and a disallowed user.
func TestProgrammaticAPILogin(t *testing.T) {
	env := testenv.New(t)
	env.Add(scenarios.NewIDP([]*scenarios.User{
		{Email: "user1@dogs.test"},
		{Email: "user1@cats.test"},
	}))

	up := upstreams.HTTP(nil)
	up.Handle("/by-domain", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	route := up.Route().
		From(env.SubdomainURL("api-login")).
		Policy(func(p *config.Policy) { p.AllowedDomains = []string{"dogs.test"} })
	env.AddUpstream(up)
	env.Start()
	snippets.WaitStartupComplete(env)

	authURL, err := url.Parse(env.AuthenticateURL().Value())
	require.NoError(t, err)
	routeURL := route.URL().Value() + "/by-domain"

	for _, tc := range []struct {
		email      string
		wantStatus int
	}{
		{"user1@dogs.test", http.StatusOK},
		{"user1@cats.test", http.StatusForbidden},
	} {
		t.Run(tc.email, func(t *testing.T) {
			var receivedJWT atomic.Value
			callbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tok := r.URL.Query().Get(urlutil.QueryPomeriumJWT)
				if tok == "" {
					http.Error(w, "missing pomerium_jwt", http.StatusBadRequest)
					return
				}
				receivedJWT.Store(tok)
				http.Redirect(w, r, routeURL, http.StatusFound)
			}))
			defer callbackSrv.Close()

			cj, err := cookiejar.New(nil)
			require.NoError(t, err)
			var capturedTransport http.RoundTripper
			hook := upstreams.ClientHook(func(c *http.Client) *http.Client {
				capturedTransport = c.Transport
				return &http.Client{Transport: c.Transport, Jar: cj}
			})

			res, err := up.Get(route, hook,
				upstreams.Path(endpoints.PathPomeriumAPILogin),
				upstreams.Query(url.Values{urlutil.QueryRedirectURI: {callbackSrv.URL}}),
				upstreams.Headers(map[string]string{"Accept": "application/json"}),
			)
			require.NoError(t, err)
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, res.StatusCode, "api login endpoint failed: %s", string(body))

			loginURL, err := url.Parse(strings.TrimSpace(string(body)))
			require.NoError(t, err)
			require.Equal(t, authURL.Hostname(), loginURL.Hostname(), "programmatic login must return authenticate sign-in URL")

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, loginURL.String(), nil)
			require.NoError(t, err)
			req.Header.Set("Accept", "text/html")
			client := &http.Client{Transport: capturedTransport, Jar: cj}
			finalRes, err := upstreams.AuthenticateFlow(t.Context(), client, req, tc.email, false)
			require.NoError(t, err)
			finalRes.Body.Close()
			assert.NotEmpty(t, receivedJWT.Load(), "programmatic callback must receive pomerium_jwt")
			assert.Equal(t, tc.wantStatus, finalRes.StatusCode)
		})
	}
}
