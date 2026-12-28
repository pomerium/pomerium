package envoyconfig_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/nullable"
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
	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		cfg.Options.CodecType = nullable.From(configpb.CodecType_CODEC_TYPE_HTTP3)
	}))
	env.Start()
	snippets.WaitStartupComplete(env)

	ctx := env.Context()
	routeURL := route.URL().Value()

	loginClient := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
	t.Cleanup(loginClient.Transport.(*upstreams.Transport).Base.CloseIdleConnections)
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

	newClient := func(t *testing.T, major int) *http.Client {
		c := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
		c.Jar = nil
		c.Timeout = 15 * time.Second
		c.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		if major == 3 {
			addr := net.JoinHostPort(env.Host(), parsedRouteURL.Port())
			rt := &http3.Transport{
				TLSClientConfig: &tls.Config{RootCAs: env.ServerCAs()},
				Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
					return quic.DialAddr(ctx, addr, tlsCfg, cfg)
				},
			}
			t.Cleanup(func() { _ = rt.Close() })
			c.Transport = rt
		} else {
			base := c.Transport.(*upstreams.Transport).Base
			base.Protocols = new(http.Protocols)
			base.Protocols.SetHTTP1(major == 1)
			base.Protocols.SetHTTP2(major == 2)
			t.Cleanup(base.CloseIdleConnections)
		}
		return c
	}

	session := "_pomerium=" + sessionCookie
	type cookieCase struct {
		name   string
		fields []string
		want   []string
	}
	cases := []cookieCase{
		{"space separator", []string{"app=1; " + session}, []string{"app=1"}},
		{"tab separator", []string{"app=1;\t" + session}, []string{"app=1"}},
		{"session only", []string{"\t" + session}, nil},
		{"mixed whitespace before equals", []string{"app=1; \t _pomerium \t =" + sessionCookie + "; keep=2"}, []string{"app=1; keep=2"}},
		{"similar names", []string{"_pomerium_other=keep;\t" + session + "; _Pomerium=2"}, []string{"_pomerium_other=keep; _Pomerium=2"}},
		{"duplicate names", []string{session + "; app=1;\t_pomerium \t=second; keep=2"}, []string{"app=1; keep=2"}},
		{"internal tab", []string{session + "; _pome\trium=second; app=1"}, []string{"app=1"}},
		{"application values", []string{session + "; app=\"a b\"; data=a==; app=; keep=_pomerium=x"}, []string{"app=\"a b\"; data=a==; app=; keep=_pomerium=x"}},
		// Keep the authenticating cookie in the first field for HTTP/1.1.
		{"multiple fields", []string{session + "; app=1", "\t_pomerium \t=second", "keep=2"}, []string{"app=1; keep=2"}},
		{"session in multiple fields", []string{session + "; app=1", "keep=2;\t" + session}, []string{"app=1; keep=2"}},
	}

	unicodeCases := []cookieCase{
		{"nonbreaking space", []string{session + "; \u00a0_pomerium=second; app=1"}, []string{"app=1"}},
		{"zero width space", []string{session + "; _pomerium\u200b=second; app=1"}, []string{"app=1"}},
	}

	for _, proto := range []struct {
		name  string
		major int
	}{{"http1", 1}, {"http2", 2}, {"http3", 3}} {
		t.Run(proto.name, func(t *testing.T) {
			client := newClient(t, proto.major)
			run := func(tc cookieCase, rejectHeader bool) {
				t.Run(tc.name, func(t *testing.T) {
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, routeURL+"/echo", nil)
					require.NoError(t, err)
					for _, field := range tc.fields {
						req.Header.Add("Cookie", field)
					}
					resp, err := client.Do(req)
					if rejectHeader {
						if resp != nil {
							resp.Body.Close()
						}
						require.ErrorIs(t, err, &http3.Error{Remote: true, ErrorCode: http3.ErrCodeFrameError})
						require.ErrorContains(t, err, "http3.invalid_header_field")
						return
					}
					require.NoError(t, err)
					defer resp.Body.Close()
					require.Equal(t, http.StatusOK, resp.StatusCode)
					require.Equal(t, proto.major, resp.ProtoMajor)

					var got []string
					require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
					for _, field := range got {
						require.False(t, strings.Contains(field, sessionCookie), "upstream received the session value")
					}
					assert.Equal(t, tc.want, got)
				})
			}
			for _, tc := range cases {
				run(tc, false)
			}
			if proto.major > 1 {
				run(cookieCase{"split cookie", []string{"app=1", "\t" + session}, []string{"app=1"}}, false)
			}
			// Envoy rejects non-ASCII field values at the HTTP/3 codec before Lua runs.
			for _, tc := range unicodeCases {
				run(tc, proto.major == 3)
			}
		})
	}
}
