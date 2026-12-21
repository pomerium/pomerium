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

// TestProxyIntegration covers end-to-end Envoy + Proxy behaviors that were
// previously exercised only in the Docker Compose integration suite:
// query encoding, load balancing policies, overlapping per-route downstream
// client CAs, /.pomerium/jwt parity and timestamp format, literal-IP HTTPS
// upstreams, and control-plane endpoints.
func TestProxyIntegration(t *testing.T) {
	env := testenv.New(t)
	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "user1@dogs.test"}}))
	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		cfg.Options.RuntimeFlags[config.RuntimeFlagPomeriumJWTEndpoint] = true
	}))

	// 1. Echo upstream for query encoding, JWT header, and overlapping mTLS paths.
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

	ca1PEM, cert1 := newTestClientCAAndCert(t, "CA 1", "client-1")
	ca2PEM, cert2 := newTestClientCAAndCert(t, "CA 2", "client-2")
	ca1Route := echoUp.Route().
		From(env.SubdomainURL("mtls-overlap")).
		Policy(func(p *config.Policy) {
			p.ID = "mtls-ca1"
			p.Path = "/ca1"
			p.TLSDownstreamClientCA = base64.StdEncoding.EncodeToString(ca1PEM)
			p.AllowPublicUnauthenticatedAccess = true
		})
	ca2Route := echoUp.Route().
		From(env.SubdomainURL("mtls-overlap")).
		Policy(func(p *config.Policy) {
			p.ID = "mtls-ca2"
			p.Path = "/ca2"
			p.TLSDownstreamClientCA = base64.StdEncoding.EncodeToString(ca2PEM)
			p.AllowPublicUnauthenticatedAccess = true
		})

	// 2. Three distinct HTTP backends for ROUND_ROBIN, RING_HASH, and MAGLEV.
	lbServers := make([]*httptest.Server, 3)
	lbURLs := make([]string, 3)
	for i := range lbServers {
		id := string(rune('1' + i))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("backend-" + id))
		}))
		t.Cleanup(srv.Close)
		lbServers[i] = srv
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
	env.AddUpstream(echoUp)

	// 3. HTTPS upstream addressed by literal IP (127.0.0.1) with IP SAN cert.
	ipUp := upstreams.HTTP(values.Bind(env.SubdomainURL("ip-up"), func(_ string) *tls.Config {
		cert := env.NewServerCert(&x509.Certificate{IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}})
		return &tls.Config{
			RootCAs:      env.ServerCAs(),
			Certificates: []tls.Certificate{tls.Certificate(*cert)},
			NextProtos:   []string{"http/1.1", "h2"},
		}
	}))
	ipUp.Handle("/", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			_, _ = w.Write([]byte("https"))
		} else {
			_, _ = w.Write([]byte("http"))
		}
	})
	ipRoute := ipUp.Route().
		From(env.SubdomainURL("ip-up")).
		To(values.Bind(ipUp.Addr(), func(addr string) string {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				panic(err)
			}
			return "https://127.0.0.1:" + port
		})).
		Policy(func(p *config.Policy) { p.AllowPublicUnauthenticatedAccess = true })
	env.AddUpstream(ipUp)

	env.Start()
	snippets.WaitStartupComplete(env)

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
		cj, err := cookiejar.New(nil)
		require.NoError(t, err)
		shared := http.Client{Jar: cj}
		hook := upstreams.ClientHook(func(c *http.Client) *http.Client {
			shared.Transport = c.Transport
			return &shared
		})

		// Sign in once on the lb host so session-hashed policies hash consistently.
		res, err := echoUp.Get(rrRoute, hook, upstreams.Path("/round-robin"), upstreams.AuthenticateAs("user1@dogs.test"))
		require.NoError(t, err)
		_, _ = io.ReadAll(res.Body)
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
			// Use a fresh transport per call so each client certificate negotiates
			// its own TLS handshake instead of reusing an earlier HTTP/2 connection.
			var certs []tls.Certificate
			if cert != nil {
				certs = []tls.Certificate{*cert}
			}
			client := &http.Client{Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: env.ServerCAs(), Certificates: certs},
			}}
			res, err := echoUp.Get(r, upstreams.Path(path), upstreams.ClientHook(func(*http.Client) *http.Client { return client }))
			require.NoError(t, err)
			_, _ = io.ReadAll(res.Body)
			res.Body.Close()
			return res.StatusCode
		}
		assert.Equal(t, http.StatusOK, req(ca1Route, "/ca1", cert1))
		assert.Equal(t, httputil.StatusInvalidClientCertificate, req(ca2Route, "/ca2", cert1))
		assert.Equal(t, httputil.StatusInvalidClientCertificate, req(ca1Route, "/ca1", cert2))
		assert.Equal(t, http.StatusOK, req(ca2Route, "/ca2", cert2))
		assert.Equal(t, httputil.StatusInvalidClientCertificate, req(ca1Route, "/ca1", nil))
		assert.Equal(t, httputil.StatusInvalidClientCertificate, req(ca2Route, "/ca2", nil))
	})

	t.Run("pomerium jwt parity and timestamps", func(t *testing.T) {
		cj, err := cookiejar.New(nil)
		require.NoError(t, err)
		shared := http.Client{Jar: cj}
		hook := upstreams.ClientHook(func(c *http.Client) *http.Client {
			shared.Transport = c.Transport
			return &shared
		})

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
		res, err := ipUp.Get(ipRoute)
		require.NoError(t, err)
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode)
		assert.Equal(t, "https", string(body))
	})

	t.Run("control plane endpoints", func(t *testing.T) {
		for _, path := range []string{endpoints.PathPing, endpoints.PathHealthz} {
			res, err := echoUp.Get(qsRoute, upstreams.Path(path))
			require.NoError(t, err)
			_, _ = io.ReadAll(res.Body)
			res.Body.Close()
			assert.Equal(t, http.StatusOK, res.StatusCode, path)
		}
		noRedirect := upstreams.ClientHook(func(c *http.Client) *http.Client {
			cp := *c
			cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			return &cp
		})
		res, err := echoUp.Get(qsRoute, noRedirect, upstreams.Path("/.pomerium"))
		require.NoError(t, err)
		_, _ = io.ReadAll(res.Body)
		res.Body.Close()
		assert.Equal(t, 3, res.StatusCode/100, "/.pomerium should redirect")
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

func newTestClientCAAndCert(t *testing.T, caCN, clientCN string) ([]byte, *tls.Certificate) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: caCN},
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
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: clientCN},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	return caPEM, &tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
	}
}
