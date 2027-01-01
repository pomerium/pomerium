package envoyconfig_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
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

	var sessionCookie string
	for _, c := range loginClient.Jar.Cookies(loginReq.URL) {
		if c.Name == "_pomerium" {
			sessionCookie = c.Value
			break
		}
	}
	require.NotEmpty(t, sessionCookie)

	session := "_pomerium=" + sessionCookie
	for _, major := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("http%d", major), func(t *testing.T) {
			client := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
			client.Jar = nil
			client.Timeout = 15 * time.Second
			client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}
			if major == 3 {
				addr := net.JoinHostPort(env.Host(), loginReq.URL.Port())
				rt := &http3.Transport{
					TLSClientConfig: &tls.Config{RootCAs: env.ServerCAs()},
					Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
						return quic.DialAddr(ctx, addr, tlsCfg, cfg)
					},
				}
				t.Cleanup(func() { _ = rt.Close() })
				client.Transport = rt
			} else {
				base := client.Transport.(*upstreams.Transport).Base
				base.Protocols = new(http.Protocols)
				base.Protocols.SetHTTP1(major == 1)
				base.Protocols.SetHTTP2(major == 2)
				t.Cleanup(base.CloseIdleConnections)
			}

			check := func(name string, fields []string, want ...string) {
				t.Run(name, func(t *testing.T) {
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, routeURL+"/echo", nil)
					require.NoError(t, err)
					req.Header["Cookie"] = fields
					resp, err := client.Do(req)
					require.NoError(t, err)
					defer resp.Body.Close()
					require.Equal(t, http.StatusOK, resp.StatusCode)
					require.Equal(t, major, resp.ProtoMajor)

					var got []string
					require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
					// Don't print a session token on failure.
					require.True(t, slices.Equal(got, want), "expected only %q upstream", want)
				})
			}
			check("tab separator", []string{"app=1;\t" + session}, "app=1")
			check("session only", []string{"\t" + session})
			check("mixed padding", []string{"app=1; \t _pomerium \t =" + sessionCookie + "; keep=2"}, "app=1; keep=2")
			check("repeated fields", []string{session + "; app=1", "\t" + session, "keep=2"}, "app=1; keep=2")
			if major > 1 {
				check("split cookie", []string{"app=1", "\t" + session}, "app=1")
			}
		})
	}
}
