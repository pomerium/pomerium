package proxy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/internal/testenv/values"
	"github.com/pomerium/pomerium/pkg/endpoints"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/nullable"
)

func TestProxyIntegration(t *testing.T) {
	ca1PEM, cert1, revokedCert1, crl1PEM := newClientCAWithRevokedCert(t, "client-ca-1")
	ca2PEM, cert2, _, _ := newClientCAWithRevokedCert(t, "client-ca-2")

	env := testenv.New(t)
	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "user1@dogs.test"}}))
	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		cfg.Options.RuntimeFlags[config.RuntimeFlagPomeriumJWTEndpoint] = true
		cfg.Options.DownstreamMTLS.CRL = base64.StdEncoding.EncodeToString(crl1PEM)
	}))

	echoHandler := func(w http.ResponseWriter, r *http.Request) {
		q := make(map[string]string, len(r.URL.Query()))
		for k, v := range r.URL.Query() {
			if len(v) > 0 {
				q[k] = v[0]
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path":  r.URL.Path,
			"query": q,
			"jwt":   r.Header.Get(httputil.HeaderPomeriumJWTAssertion),
		})
	}
	echoUp := upstreams.HTTP(nil)
	for _, p := range []string{"/", "/ca1", "/ca2"} {
		echoUp.Handle(p, echoHandler)
	}

	qsRoute := echoUp.Route().
		From(env.SubdomainURL("qs")).
		Policy(func(p *config.Policy) { p.AllowPublicUnauthenticatedAccess = true })

	jwtRoute := echoUp.Route().
		From(env.SubdomainURL("jwt")).
		Policy(func(p *config.Policy) {
			p.AllowAnyAuthenticatedUser = true
			p.PassIdentityHeaders = new(true)
		})

	mtlsRoute := func(id, path string, caPEM []byte) testenv.Route {
		return echoUp.Route().
			From(env.SubdomainURL("mtls-overlap")).
			Policy(func(p *config.Policy) {
				p.ID = id
				p.Path = path
				p.TLSDownstreamClientCA = base64.StdEncoding.EncodeToString(caPEM)
				p.AllowPublicUnauthenticatedAccess = true
			})
	}
	ca1Route := mtlsRoute("mtls-ca1", "/ca1", ca1PEM)
	ca2Route := mtlsRoute("mtls-ca2", "/ca2", ca2PEM)

	lbURLs := make([]string, 3)
	for i := range lbURLs {
		id := string(rune('1' + i))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("backend-" + id))
		}))
		t.Cleanup(srv.Close)
		lbURLs[i] = srv.URL
	}
	lbWeighted, err := config.ParseWeightedUrls(lbURLs...)
	require.NoError(t, err)
	lbRoute := func(prefix string, policy configpb.LoadBalancingPolicy) testenv.Route {
		return echoUp.Route().
			From(env.SubdomainURL("lb")).
			Policy(func(p *config.Policy) {
				p.Prefix = prefix
				p.To = lbWeighted
				p.LoadBalancingPolicy = nullable.From(policy)
				p.AllowAnyAuthenticatedUser = true
			})
	}
	rrRoute := lbRoute("/round-robin", configpb.LoadBalancingPolicy_LOAD_BALANCING_POLICY_ROUND_ROBIN)
	rhRoute := lbRoute("/ring-hash", configpb.LoadBalancingPolicy_LOAD_BALANCING_POLICY_RING_HASH)
	maglevRoute := lbRoute("/maglev", configpb.LoadBalancingPolicy_LOAD_BALANCING_POLICY_MAGLEV)

	ipSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			_, _ = w.Write([]byte("https"))
		} else {
			_, _ = w.Write([]byte("http"))
		}
	}))
	ipCert := env.NewServerCert(&x509.Certificate{IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}})
	ipSrv.TLS = &tls.Config{
		RootCAs:      env.ServerCAs(),
		Certificates: []tls.Certificate{tls.Certificate(*ipCert)},
		NextProtos:   []string{"http/1.1", "h2"},
	}
	ipSrv.StartTLS()
	t.Cleanup(ipSrv.Close)

	ipRoute := echoUp.Route().
		From(env.SubdomainURL("ip-up")).
		To(values.Const(ipSrv.URL)).
		Policy(func(p *config.Policy) { p.AllowPublicUnauthenticatedAccess = true })

	env.AddUpstream(echoUp)
	env.Start()
	snippets.WaitStartupComplete(env)

	newSharedHook := func(t *testing.T) upstreams.RequestOption {
		t.Helper()
		cj, err := cookiejar.New(nil)
		require.NoError(t, err)
		shared := http.Client{Jar: cj}
		return upstreams.ClientHook(func(c *http.Client) *http.Client {
			shared.Transport = c.Transport
			return &shared
		})
	}

	t.Run("query string params", func(t *testing.T) {
		res, err := echoUp.Get(qsRoute, upstreams.Query(url.Values{
			"q1": {"a&b&c"},
			"q2": {"x?y?z"},
		}))
		require.NoError(t, err)
		defer res.Body.Close()
		require.Equal(t, http.StatusOK, res.StatusCode)

		var out struct {
			Query map[string]string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(res.Body).Decode(&out))
		assert.Equal(t, map[string]string{"q1": "a&b&c", "q2": "x?y?z"}, out.Query)
	})

	t.Run("load balancer", func(t *testing.T) {
		hook := newSharedHook(t)
		res, err := echoUp.Get(rrRoute, hook, upstreams.Path("/round-robin"), upstreams.AuthenticateAs("user1@dogs.test"))
		require.NoError(t, err)
		res.Body.Close()
		require.Equal(t, http.StatusOK, res.StatusCode)

		sample := func(t *testing.T, r testenv.Route, path string) map[string]int {
			t.Helper()
			dist := map[string]int{}
			for range 30 {
				res, err := echoUp.Get(r, hook, upstreams.Path(path))
				require.NoError(t, err)
				body, err := io.ReadAll(res.Body)
				res.Body.Close()
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, res.StatusCode)
				dist[string(body)]++
			}
			return dist
		}

		t.Run("round-robin", func(t *testing.T) {
			dist := sample(t, rrRoute, "/round-robin")
			assert.Len(t, dist, 3, "round-robin must hit all 3 backends, got %v", dist)
			for backend, count := range dist {
				assert.InDelta(t, 10, count, 3, "uneven round-robin count for %s: %v", backend, dist)
			}
		})
		for _, tc := range []struct {
			name  string
			route testenv.Route
			path  string
		}{
			{"ring-hash", rhRoute, "/ring-hash"},
			{"maglev", maglevRoute, "/maglev"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dist := sample(t, tc.route, tc.path)
				assert.Len(t, dist, 1, "%s must stick to one backend, got %v", tc.name, dist)
			})
		}
	})

	t.Run("multiple downstream client CAs", func(t *testing.T) {
		req := func(r testenv.Route, path string, cert *tls.Certificate) int {
			var certs []tls.Certificate
			if cert != nil {
				certs = []tls.Certificate{*cert}
			}
			client := &http.Client{Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: env.ServerCAs(), Certificates: certs},
			}}
			res, err := echoUp.Get(r, upstreams.Path(path), upstreams.ClientHook(func(*http.Client) *http.Client { return client }))
			require.NoError(t, err)
			res.Body.Close()
			return res.StatusCode
		}
		for _, tc := range []struct {
			name  string
			route testenv.Route
			path  string
			cert  *tls.Certificate
			want  int
		}{
			{"ca1 valid", ca1Route, "/ca1", cert1, http.StatusOK},
			{"ca1 revoked", ca1Route, "/ca1", revokedCert1, httputil.StatusInvalidClientCertificate},
			{"ca1 cert on ca2", ca2Route, "/ca2", cert1, httputil.StatusInvalidClientCertificate},
			{"ca2 cert on ca1", ca1Route, "/ca1", cert2, httputil.StatusInvalidClientCertificate},
			{"ca2 valid", ca2Route, "/ca2", cert2, http.StatusOK},
			{"ca1 no cert", ca1Route, "/ca1", nil, httputil.StatusInvalidClientCertificate},
			{"ca2 no cert", ca2Route, "/ca2", nil, httputil.StatusInvalidClientCertificate},
		} {
			assert.Equal(t, tc.want, req(tc.route, tc.path, tc.cert), tc.name)
		}
	})

	t.Run("pomerium jwt parity and timestamps", func(t *testing.T) {
		hook := newSharedHook(t)

		res, err := echoUp.Get(jwtRoute, hook, upstreams.AuthenticateAs("user1@dogs.test"))
		require.NoError(t, err)
		var out struct {
			JWT string `json:"jwt"`
		}
		require.NoError(t, json.NewDecoder(res.Body).Decode(&out))
		res.Body.Close()
		require.Equal(t, http.StatusOK, res.StatusCode)
		require.NotEmpty(t, out.JWT)

		p1 := decodeRawJWTPayload(t, out.JWT)
		digitsOnly := regexp.MustCompile(`^\d+$`)
		assert.Regexp(t, digitsOnly, p1["iat"])
		assert.Regexp(t, digitsOnly, p1["exp"])
		jwtURL, err := url.Parse(jwtRoute.URL().Value())
		require.NoError(t, err)
		assert.Equal(t, jwtURL.Hostname(), p1["iss"])
		assert.Equal(t, jwtURL.Hostname(), p1["aud"])

		res, err = echoUp.Get(jwtRoute, hook, upstreams.Path(endpoints.PathPomeriumJWT))
		require.NoError(t, err)
		spaJWT, err := io.ReadAll(res.Body)
		res.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, res.StatusCode)

		p2 := decodeRawJWTPayload(t, string(spaJWT))
		for _, k := range []string{"iat", "exp", "jti"} {
			delete(p1, k)
			delete(p2, k)
		}
		assert.Equal(t, p1, p2)
	})

	t.Run("upstream via IP address", func(t *testing.T) {
		reqCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		res, err := echoUp.Get(ipRoute, upstreams.Context(reqCtx))
		require.NoError(t, err)
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode)
		assert.Equal(t, "https", string(body))
	})

	t.Run("control plane and hardening", func(t *testing.T) {
		client := &http.Client{
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: env.ServerCAs()}},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		doReq := func(rawURL string, headers map[string]string) (*http.Response, []byte) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
			require.NoError(t, err)
			for k, v := range headers {
				req.Header[k] = []string{v}
			}
			res, err := client.Do(req)
			require.NoError(t, err)
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			require.NoError(t, err)
			return res, body
		}
		qsOrigin, jwtOrigin, authOrigin := qsRoute.URL().Value(), jwtRoute.URL().Value(), env.AuthenticateURL().Value()
		for _, tc := range []struct {
			name    string
			url     string
			headers map[string]string
			want    int
		}{
			{"proxy ping", qsOrigin + endpoints.PathPing, nil, http.StatusOK},
			{"proxy healthz", qsOrigin + endpoints.PathHealthz, nil, http.StatusOK},
			{"auth ping", authOrigin + endpoints.PathPing, nil, http.StatusOK},
			{"auth healthz", authOrigin + endpoints.PathHealthz, nil, http.StatusOK},
			{"auth dashboard", authOrigin + "/.pomerium/", nil, http.StatusFound},
			{"signed-out user", jwtOrigin + "/.pomerium/user", map[string]string{"Accept": "text/html"}, http.StatusFound},
			{"signed-out jwt", jwtOrigin + endpoints.PathPomeriumJWT, map[string]string{"Accept": "text/html"}, http.StatusFound},
			{"signed-out webauthn", jwtOrigin + "/.pomerium/webauthn", map[string]string{"Accept": "text/html"}, http.StatusFound},
			{"underscore header rejected", qsOrigin + "/", map[string]string{"Bad_Header": "1"}, http.StatusBadRequest},
			{"escaped backslash rejected", qsOrigin + "/a%5cb", nil, http.StatusBadRequest},
		} {
			res, _ := doReq(tc.url, tc.headers)
			assert.Equal(t, tc.want, res.StatusCode, tc.name)
		}
		for _, origin := range []string{qsOrigin, authOrigin} {
			res, _ := doReq(origin+"/.pomerium", nil)
			assert.Equal(t, 3, res.StatusCode/100, origin+"/.pomerium")
		}
		res, body := doReq(qsOrigin+endpoints.PathJWKS, nil)
		require.Equal(t, http.StatusOK, res.StatusCode)
		var jwks struct {
			Keys []any `json:"keys"`
		}
		require.NoError(t, json.Unmarshal(body, &jwks))
		assert.NotEmpty(t, jwks.Keys)
	})
}

func decodeRawJWTPayload(t *testing.T, raw string) map[string]any {
	t.Helper()
	parts := strings.Split(raw, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var out map[string]any
	require.NoError(t, dec.Decode(&out))
	return out
}

func newClientCAWithRevokedCert(t *testing.T, cn string) (caPEM []byte, validCert, revokedCert *tls.Certificate, crlPEM []byte) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	issue := func(serial int64, leafCN string) *tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: leafCN},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		require.NoError(t, err)
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	validCert = issue(2, cn+"-valid")
	revokedCert = issue(3, cn+"-revoked")
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber:   big.NewInt(3),
			RevocationTime: now.Add(-time.Minute),
		}},
	}, caCert, caKey)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		validCert,
		revokedCert,
		pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})
}
