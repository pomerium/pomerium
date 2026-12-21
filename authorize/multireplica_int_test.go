//go:build !windows

package authorize_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace/noop"
	"golang.org/x/net/publicsuffix"
	"gopkg.in/yaml.v3"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/internal/testutil/mockidp"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/cmd/pomerium"
	"github.com/pomerium/pomerium/pkg/contextutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	"github.com/pomerium/pomerium/pkg/envoy/files"
	"github.com/pomerium/pomerium/pkg/grpc"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/health"
	"github.com/pomerium/pomerium/pkg/netutil"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

const (
	subprocessConfigEnv = "POMERIUM_TEST_SUBPROCESS_CONFIG"
	startupBudget       = 60 * time.Second
	convergenceBudget   = 30 * time.Second
	reportsOrigin       = "https://reports.localhost.pomerium.io"
	financeOrigin       = "https://finance.localhost.pomerium.io"
)

func TestMain(m *testing.M) {
	if cfgPath := os.Getenv(subprocessConfigEnv); cfgPath != "" {
		ctx := trace.NewContext(contextutil.SetupSignals(context.Background()), trace.NoopClient{})
		src, err := config.NewFileOrEnvironmentSource(ctx, cfgPath, files.Lockfile().Version)
		if err == nil {
			err = pomerium.Run(ctx, src)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "pomerium subprocess error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestTwoReplicaConvergence runs two independent Pomerium processes against one
// shared databroker across every supported storage engine (memory, file,
// postgres). Separate OS processes guarantee isolated authorization caches and
// sync streams, so convergence cannot pass through shared process globals.
func TestTwoReplicaConvergence(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping multi-replica integration test in short mode")
	}

	backends := []struct {
		name       string
		persistent bool
		dsn        func(*testing.T) string
	}{
		{name: config.StorageInMemoryName},
		{name: config.StorageFileName, persistent: true, dsn: func(t *testing.T) string { return t.TempDir() }},
		{name: config.StoragePostgresName, persistent: true, dsn: func(t *testing.T) string {
			if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
				t.Skip("GitHub Actions cannot run Docker on macOS")
			}
			// Earlier tests in this package using internal/testenv install a global
			// panicTracer, while testcontainers' ExtractDockerHost dials Docker with
			// context.Background(). Use a noop provider around container start/stop.
			prev := otel.GetTracerProvider()
			otel.SetTracerProvider(noop.NewTracerProvider())
			t.Cleanup(func() { otel.SetTracerProvider(prev) })
			return testutil.StartPostgres(t)
		}},
	}

	for _, b := range backends {
		t.Run("storage="+b.name, func(t *testing.T) {
			var dsn string
			if b.dsn != nil {
				dsn = b.dsn(t)
			}
			c := newMultiReplicaCluster(t, b.name, dsn)

			t.Run("logout converges from A to warm B", func(t *testing.T) {
				aliceA, aliceB := c.signInPair(t, "alice@company.com")
				bobA, bobB := c.signInPair(t, "bob@company.com")

				// Warm both replicas' authorization caches and snapshot pre-logout
				// cookies so browser cookie deletion alone cannot satisfy the check.
				c.assertPairReaches(t, aliceA, aliceB, reportsOrigin+"/warm")
				c.assertPairReaches(t, bobA, bobB, reportsOrigin+"/bob-warm")
				staleA := c.cloneCookies(t, aliceA, c.replicaA.proxyAddr)
				staleB := c.cloneCookies(t, aliceB, c.replicaB.proxyAddr)

				signOutAt := c.signOut(t, aliceA, reportsOrigin)

				// Replica A must stop allowing access immediately; warm replica B within 30s.
				c.assertDenied(t, staleA, reportsOrigin+"/after-logout-a/", http.StatusUnauthorized, "replica A must deny immediately after sign-out")
				dialsBefore := staleB.dials.Load()
				elapsed := c.waitStatus(t, signOutAt, staleB, reportsOrigin+"/poll-logout-b", http.StatusUnauthorized, "replica B still allowed pre-logout cookie")
				t.Logf("[%s] logout convergence on warm replica B: %s", b.name, elapsed)

				// Prove the denied request reached replica B and never reached upstream.
				reqID := c.assertDenied(t, staleB, reportsOrigin+"/after-logout-b/", http.StatusUnauthorized, "replica B must deny after convergence")
				assert.Greater(t, staleB.dials.Load(), dialsBefore, "probe must dial replica B")
				require.NotEmpty(t, reqID)
				assert.Eventually(t, func() bool {
					return strings.Contains(c.replicaB.dumpLogs(), reqID)
				}, 5*time.Second, 50*time.Millisecond, "replica B logs must contain request ID %s", reqID)

				c.assertPairReaches(t, bobA, bobB, reportsOrigin+"/bob-still")
			})

			t.Run("administrative revocation converges on both replicas", func(t *testing.T) {
				aliceA, aliceB := c.signInPair(t, "alice@company.com")
				bobA, bobB := c.signInPair(t, "bob@company.com")

				warmA := c.mustGetApp(t, aliceA, reportsOrigin+"/rev-warm-a")
				require.NotEmpty(t, warmA.SessionID)
				assert.Equal(t, "replica-b", c.mustGetApp(t, aliceB, reportsOrigin+"/rev-warm-b").Replica)
				revA := c.cloneCookies(t, aliceA, c.replicaA.proxyAddr)
				revB := c.cloneCookies(t, aliceB, c.replicaB.proxyAddr)

				revokedAt := time.Now()
				require.NoError(t, session.Delete(t.Context(), c.dbClient(t), warmA.SessionID))

				elA, elB := c.waitBoth(t, revokedAt, revA, reportsOrigin+"/poll-rev-a", revB, reportsOrigin+"/poll-rev-b", http.StatusUnauthorized, "session delete convergence")
				t.Logf("[%s] administrative revocation convergence: A=%s B=%s", b.name, elA, elB)

				c.assertDenied(t, revA, reportsOrigin+"/rev-after-a/", http.StatusUnauthorized, "replica A after revocation")
				c.assertDenied(t, revB, reportsOrigin+"/rev-after-b/", http.StatusUnauthorized, "replica B after revocation")
				c.assertPairReaches(t, bobA, bobB, reportsOrigin+"/rev-bob")
			})

			t.Run("changed claims converge on both replicas", func(t *testing.T) {
				email := fmt.Sprintf("claims-%s@company.com", uuid.NewString()[:8])
				c.setUser(email, []string{"engineering", "admins"}, "engineering")
				clientA, clientB := c.signInPair(t, email)
				res, _ := c.get(t, clientA, financeOrigin+"/claims-sso", "text/html")
				require.Equal(t, http.StatusOK, res.StatusCode)

				assert.Equal(t, "engineering", c.mustGetApp(t, clientA, reportsOrigin+"/claims-init-a").Department)
				assert.Equal(t, "engineering", c.mustGetApp(t, clientB, financeOrigin+"/claims-init-b").Department)

				// Remove one of two groups (leaving admins) and change department.
				probeA := c.cloneCookies(t, clientA, c.replicaA.proxyAddr)
				probeB := c.cloneCookies(t, clientB, c.replicaB.proxyAddr)
				changedAt := time.Now()
				c.setUser(email, []string{"admins"}, "research")

				elA, elB := c.waitBoth(t, changedAt, probeA, reportsOrigin+"/claims-poll-a", probeB, reportsOrigin+"/claims-poll-b", http.StatusForbidden, "changed claims convergence")
				t.Logf("[%s] changed claims convergence: A=%s B=%s", b.name, elA, elB)

				for name, cli := range map[string]*replicaClient{"replica-a": probeA, "replica-b": probeB} {
					fin := c.mustGetApp(t, cli, financeOrigin+"/claims-after")
					assert.Equal(t, upstreamEcho{Replica: name, Groups: "admins", Department: "research", SessionID: fin.SessionID}, fin)
				}
			})

			if b.persistent {
				t.Run("persistent restart and outage recovery", func(t *testing.T) {
					aliceA, aliceB := c.signInPair(t, "alice@company.com")
					bobA, bobB := c.signInPair(t, "bob@company.com")

					warmAlice := c.mustGetApp(t, aliceA, reportsOrigin+"/persist-alice-a")
					assert.Equal(t, "replica-b", c.mustGetApp(t, aliceB, reportsOrigin+"/persist-alice-b").Replica)
					assert.Equal(t, "replica-b", c.mustGetApp(t, bobB, reportsOrigin+"/persist-bob-b").Replica)

					staleBobB := c.cloneCookies(t, bobB, c.replicaB.proxyAddr)
					bobSignOutAt := c.signOut(t, bobA, reportsOrigin)
					c.waitStatus(t, bobSignOutAt, staleBobB, reportsOrigin+"/persist-bob-poll", http.StatusUnauthorized, "replica B did not converge on Bob sign-out")

					// Simulate a databroker outage, then restart databroker on the
					// same storage and restart replica B for cold-cache recovery.
					c.databroker.stop()
					outageCtx, cancelOutage := context.WithTimeout(t.Context(), 2*time.Second)
					defer cancelOutage()
					_, outageErr := session.Get(outageCtx, c.dbClient(t), warmAlice.SessionID)
					require.Error(t, outageErr, "databroker must be unreachable during outage")

					c.databroker.start()
					c.replicaB.stop()
					c.replicaB.start()

					c.waitStatus(t, time.Now(), aliceB, reportsOrigin+"/persist-alice-after-b", http.StatusOK, "replica B did not recover Alice after persistent restart")
					assert.Equal(t, "replica-a", c.mustGetApp(t, aliceA, reportsOrigin+"/persist-alice-after-a").Replica)
					c.assertDenied(t, staleBobB, reportsOrigin+"/persist-bob-after-b/", http.StatusUnauthorized, "Bob must remain signed out after restart")

					staleAliceB := c.cloneCookies(t, aliceB, c.replicaB.proxyAddr)
					aliceSignOutAt := c.signOut(t, aliceA, reportsOrigin)
					el := c.waitStatus(t, aliceSignOutAt, staleAliceB, reportsOrigin+"/persist-alice-logout-b", http.StatusUnauthorized, "replica B did not converge on Alice sign-out after recovery")
					t.Logf("[%s] post-outage logout convergence on replica B: %s", b.name, el)
				})
			}
		})
	}
}

type multiReplicaCluster struct {
	caPool                         *x509.CertPool
	sharedKey                      []byte
	idp                            *mockidp.IDP
	idpURL                         string
	upstream                       *upstreamRecorder
	databroker, replicaA, replicaB *pomeriumProc
}

func newMultiReplicaCluster(t *testing.T, storageType, storageDSN string) *multiReplicaCluster {
	t.Helper()

	certDir := filepath.Join(testutil.ModRoot(), "internal", "testenv", "certs")
	caBytes, err := os.ReadFile(filepath.Join(certDir, "ca.pem"))
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(caBytes))

	idp := mockidp.New(mockidp.Config{AccessTokenLifetime: 2 * time.Second})
	c := &multiReplicaCluster{
		caPool: caPool, sharedKey: cryptutil.NewKey(), idp: idp, idpURL: idp.Start(t),
		upstream: newUpstreamRecorder(t),
	}
	c.setUser("alice@company.com", []string{"engineering", "admins"}, "engineering")
	c.setUser("bob@company.com", []string{"engineering"}, "product")

	tmpDir := t.TempDir()
	sharedKeyB64 := base64.StdEncoding.EncodeToString(c.sharedKey)
	cookieKeyB64 := cryptutil.NewBase64Key()

	startProc := func(name, services string, extra func(cfg map[string]any)) *pomeriumProc {
		ports, err := netutil.AllocatePorts(4)
		require.NoError(t, err)
		dir := filepath.Join(tmpDir, name)
		require.NoError(t, os.MkdirAll(dir, 0o755))
		// Keep UNIX socket paths under macOS's 104-byte sockaddr_un limit.
		sockDir, err := os.MkdirTemp("/tmp", "pmr-") //nolint:usetesting // t.TempDir exceeds macOS sockaddr_un path limit
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

		cfg := map[string]any{
			"services": services, "address": "127.0.0.1:" + ports[0],
			"grpc_address": "127.0.0.1:" + ports[1], "grpc_insecure": true,
			"envoy_admin_address": "127.0.0.1:" + ports[2], "health_check_addr": "127.0.0.1:" + ports[3],
			"autocert": false, "log_level": "info", "proxy_log_level": "warn",
			"certificate_file": filepath.Join(certDir, "trusted.pem"), "certificate_key_file": filepath.Join(certDir, "trusted-key.pem"),
			"certificate_authority_file": filepath.Join(certDir, "ca.pem"),
			"shared_secret":              sharedKeyB64, "cookie_secret": cookieKeyB64,
			"authenticate_service_url": "https://authenticate.localhost.pomerium.io",
			"idp_provider":             "oidc", "idp_provider_url": c.idpURL,
			"idp_client_id": "test-client", "idp_client_secret": "test-secret",
			"idp_scopes": []string{"openid", "profile", "email", "groups", "offline_access"},
		}
		extra(cfg)

		cfgPath := filepath.Join(dir, "config.yaml")
		bs, err := yaml.Marshal(cfg)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(cfgPath, bs, 0o600))

		p := &pomeriumProc{
			t: t, name: name, dir: dir, sockDir: sockDir, cfgPath: cfgPath,
			proxyAddr: "127.0.0.1:" + ports[0], grpcAddr: "127.0.0.1:" + ports[1], healthAddr: "127.0.0.1:" + ports[3],
		}
		t.Cleanup(p.stop)
		p.start()
		return p
	}

	c.databroker = startProc("databroker", "databroker", func(cfg map[string]any) {
		cfg["databroker_storage_type"] = storageType
		if storageDSN != "" {
			cfg["databroker_storage_connection_string"] = storageDSN
		}
	})

	startReplica := func(name string) *pomeriumProc {
		return startProc(name, "authenticate,authorize,proxy", func(cfg map[string]any) {
			cfg["databroker_service_url"] = "http://" + c.databroker.grpcAddr
			cfg["jwt_claims_headers"] = map[string]string{
				"X-Pomerium-Claim-Email": "email", "X-Pomerium-Claim-Groups": "groups", "X-Pomerium-Claim-Department": "department",
			}
			route := func(host, app, group string) map[string]any {
				return map[string]any{
					"from": host, "to": c.upstream.srv.URL, "pass_identity_headers": true,
					"set_request_headers": map[string]string{"X-Test-Replica": name, "X-Test-App": app},
					"policy":              []map[string]any{{"allow": map[string]any{"or": []map[string]any{{"claim/groups": group}}}}},
				}
			}
			cfg["routes"] = []map[string]any{route(reportsOrigin, "reports", "engineering"), route(financeOrigin, "finance", "admins")}
		})
	}
	c.replicaA = startReplica("replica-a")
	c.replicaB = startReplica("replica-b")
	return c
}

func (c *multiReplicaCluster) setUser(email string, groups []string, department string) {
	c.idp.SetUser(&mockidp.User{Email: email, Claims: map[string]any{"groups": slices.Clone(groups), "department": department}})
}

func (c *multiReplicaCluster) dbClient(t *testing.T) databroker.DataBrokerServiceClient {
	t.Helper()
	cc, err := grpc.NewGRPCClientConn(t.Context(), &grpc.Options{Address: c.databroker.grpcAddr, SignedJWTKey: c.sharedKey})
	require.NoError(t, err)
	t.Cleanup(func() { _ = cc.Close() })
	return databroker.NewDataBrokerServiceClient(cc)
}

type replicaClient struct {
	jar   *cookiejar.Jar
	http  *http.Client
	dials atomic.Int64
}

func (c *multiReplicaCluster) newClient(t *testing.T, proxyAddr string, jar *cookiejar.Jar) *replicaClient {
	t.Helper()
	if jar == nil {
		var err error
		jar, err = cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
		require.NoError(t, err)
	}
	rc := &replicaClient{jar: jar}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	rc.http = &http.Client{
		Jar: jar, Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: c.caPool},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if host, _, err := net.SplitHostPort(addr); err == nil && strings.HasSuffix(host, ".localhost.pomerium.io") {
					rc.dials.Add(1)
					return dialer.DialContext(ctx, network, proxyAddr)
				}
				return dialer.DialContext(ctx, network, addr)
			},
		},
	}
	return rc
}

func (c *multiReplicaCluster) cloneCookies(t *testing.T, src *replicaClient, proxyAddr string) *replicaClient {
	t.Helper()
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	require.NoError(t, err)
	for _, raw := range []string{reportsOrigin, financeOrigin, "https://authenticate.localhost.pomerium.io"} {
		u, _ := url.Parse(raw)
		jar.SetCookies(u, src.jar.Cookies(u))
	}
	return c.newClient(t, proxyAddr, jar)
}

func (c *multiReplicaCluster) get(t *testing.T, client *replicaClient, rawURL, accept string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	req.Header.Set("Accept", accept)
	hc := *client.http
	if accept == "application/json" {
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	res, err := hc.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, body
}

func (c *multiReplicaCluster) signInPair(t *testing.T, email string) (*replicaClient, *replicaClient) {
	t.Helper()
	clientA := c.newClient(t, c.replicaA.proxyAddr, nil)
	res, _ := c.get(t, clientA, reportsOrigin+"/signin", "text/html")
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.True(t, strings.HasPrefix(res.Request.URL.String(), c.idpURL+"/oidc/auth"), "expected redirect to mock IdP, got %s", res.Request.URL)
	postRes, err := clientA.http.PostForm(res.Request.URL.String(), url.Values{"email": {email}})
	require.NoError(t, err)
	_, _ = io.ReadAll(postRes.Body)
	postRes.Body.Close()
	require.Equal(t, http.StatusOK, postRes.StatusCode, "login completion failed")
	return clientA, c.newClient(t, c.replicaB.proxyAddr, clientA.jar)
}

func (c *multiReplicaCluster) signOut(t *testing.T, client *replicaClient, origin string) time.Time {
	t.Helper()
	res, _ := c.get(t, client, origin+"/.pomerium/sign_out", "text/html")
	require.Less(t, res.StatusCode, 400, "sign-out failed: %d", res.StatusCode)
	return time.Now()
}

func (c *multiReplicaCluster) mustGetApp(t *testing.T, client *replicaClient, rawURL string) upstreamEcho {
	t.Helper()
	res, body := c.get(t, client, rawURL, "application/json")
	require.Equal(t, http.StatusOK, res.StatusCode, "GET %s failed: %s", rawURL, string(body))
	var echo upstreamEcho
	require.NoError(t, json.Unmarshal(body, &echo), "invalid JSON: %s", string(body))
	return echo
}

func (c *multiReplicaCluster) assertPairReaches(t *testing.T, clientA, clientB *replicaClient, path string) {
	t.Helper()
	assert.Equal(t, "replica-a", c.mustGetApp(t, clientA, path+"-a").Replica)
	assert.Equal(t, "replica-b", c.mustGetApp(t, clientB, path+"-b").Replica)
}

func (c *multiReplicaCluster) assertDenied(t *testing.T, client *replicaClient, pathPrefix string, want int, msg string) string {
	t.Helper()
	res, body := c.get(t, client, pathPrefix+uuid.NewString(), "application/json")
	assert.Equal(t, want, res.StatusCode, msg)
	_, hit := c.upstream.seen.Load(res.Request.URL.Path)
	assert.False(t, hit, msg)
	if reqID := res.Header.Get("X-Request-Id"); reqID != "" {
		return reqID
	}
	var p struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(body, &p)
	return p.RequestID
}

func (c *multiReplicaCluster) pollStatus(ctx context.Context, startedAt time.Time, client *replicaClient, rawURL string, want int, desc string) (time.Duration, error) {
	deadline := startedAt.Add(convergenceBudget)
	hc := *client.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Accept", "application/json")
		res, err := hc.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode == want {
				elapsed := time.Since(startedAt)
				if elapsed > convergenceBudget {
					return elapsed, fmt.Errorf("%s exceeded budget (elapsed %s, budget %s)", desc, elapsed.Round(time.Millisecond), convergenceBudget)
				}
				return elapsed, nil
			}
		}
		if time.Now().After(deadline) {
			return time.Since(startedAt), fmt.Errorf("%s (elapsed %s, budget %s)", desc, time.Since(startedAt).Round(time.Millisecond), convergenceBudget)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (c *multiReplicaCluster) waitStatus(t *testing.T, startedAt time.Time, client *replicaClient, rawURL string, want int, desc string) time.Duration {
	t.Helper()
	elapsed, err := c.pollStatus(t.Context(), startedAt, client, rawURL, want, desc)
	require.NoError(t, err)
	return elapsed
}

func (c *multiReplicaCluster) waitBoth(t *testing.T, startedAt time.Time, clientA *replicaClient, urlA string, clientB *replicaClient, urlB string, want int, desc string) (time.Duration, time.Duration) {
	t.Helper()
	var (
		elA, elB   time.Duration
		errA, errB error
		wg         sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		elA, errA = c.pollStatus(t.Context(), startedAt, clientA, urlA, want, desc+" (replica A)")
	}()
	go func() {
		defer wg.Done()
		elB, errB = c.pollStatus(t.Context(), startedAt, clientB, urlB, want, desc+" (replica B)")
	}()
	wg.Wait()
	require.NoError(t, errA)
	require.NoError(t, errB)
	return elA, elB
}

type pomeriumProc struct {
	t                                                            *testing.T
	name, dir, sockDir, cfgPath, proxyAddr, grpcAddr, healthAddr string
	extraEnv                                                     []string

	mu      sync.Mutex
	cmd     *exec.Cmd
	done    chan struct{}
	exitErr error
}

func (p *pomeriumProc) start() {
	p.t.Helper()
	require.NoError(p.t, p.startErr())
}

func (p *pomeriumProc) startErr() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	logFile, err := os.OpenFile(filepath.Join(p.dir, "pomerium.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}

	cmd := exec.Command(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Isolate each process's cache directory (filemgr writes Envoy TLS files
	// under os.UserCacheDir) and cap Envoy concurrency via GOMAXPROCS.
	cmd.Env = append(os.Environ(),
		subprocessConfigEnv+"="+p.cfgPath,
		"HOME="+p.dir,
		"XDG_CACHE_HOME="+filepath.Join(p.dir, "cache"),
		"GOMAXPROCS=2",
		"TMPDIR="+p.sockDir,
		"POMERIUM_SOCKET_DIRECTORY="+p.sockDir,
	)
	cmd.Env = append(cmd.Env, p.extraEnv...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	_ = logFile.Close()

	done := make(chan struct{})
	p.mu.Lock()
	p.cmd, p.done, p.exitErr = cmd, done, nil
	p.mu.Unlock()
	go func() {
		err := cmd.Wait()
		p.mu.Lock()
		p.exitErr = err
		p.mu.Unlock()
		close(done)
	}()

	client := &http.Client{Timeout: time.Second}
	lastReadyz := "no response"
	for deadline := time.Now().Add(startupBudget); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		select {
		case <-done:
			p.mu.Lock()
			exitErr := p.exitErr
			p.mu.Unlock()
			return fmt.Errorf("pomerium %s exited before ready (%w)\nlogs:\n%s", p.name, exitErr, p.dumpLogs())
		default:
		}
		res, err := client.Get("http://" + p.healthAddr + "/readyz")
		if err != nil {
			lastReadyz = err.Error()
			continue
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode == http.StatusOK {
			return nil
		}
		lastReadyz = fmt.Sprintf("HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(body)))
	}
	return fmt.Errorf("pomerium %s did not become ready within %s (last /readyz: %s)\nlogs:\n%s", p.name, startupBudget, lastReadyz, p.dumpLogs())
}

func (p *pomeriumProc) stop() {
	p.mu.Lock()
	cmd, done := p.cmd, p.done
	p.cmd, p.done = nil, nil
	p.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	// Signal the whole process group so Envoy exits cleanly with Pomerium before restart.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
	}
}

func TestPomeriumProc_EarlyExitCleanupDoesNotHang(t *testing.T) {
	dir := t.TempDir()
	p := &pomeriumProc{
		t: t, name: "bad-cfg", dir: dir, sockDir: dir,
		cfgPath: filepath.Join(dir, "missing.yaml"), healthAddr: "127.0.0.1:1",
	}
	err := p.startErr()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exited before ready")

	stopped := make(chan struct{})
	go func() {
		p.stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("pomeriumProc.stop hung after early subprocess exit")
	}
}

func TestPollStatus_RejectsLateMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	c := &multiReplicaCluster{}
	rc := &replicaClient{http: srv.Client()}
	_, err := c.pollStatus(t.Context(), time.Now().Add(-convergenceBudget-time.Second), rc, srv.URL, http.StatusUnauthorized, "late match")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeded budget")
}

func (p *pomeriumProc) dumpLogs() string {
	bs, _ := os.ReadFile(filepath.Join(p.dir, "pomerium.log"))
	return string(bs)
}

type upstreamEcho struct {
	Replica    string `json:"replica"`
	Groups     string `json:"groups"`
	Department string `json:"department"`
	SessionID  string `json:"sid"`
}

type upstreamRecorder struct {
	srv  *httptest.Server
	seen sync.Map
}

func newUpstreamRecorder(t *testing.T) *upstreamRecorder {
	t.Helper()
	u := &upstreamRecorder{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.seen.Store(r.URL.Path, struct{}{})

		var claims struct {
			SID string `json:"sid"`
		}
		if rawJWT := r.Header.Get("X-Pomerium-Jwt-Assertion"); rawJWT != "" {
			_ = cryptutil.UnverifiedClaims(rawJWT, []jose.SignatureAlgorithm{jose.ES256, jose.RS256}, &claims)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(upstreamEcho{
			Replica: r.Header.Get("X-Test-Replica"), Groups: r.Header.Get("X-Pomerium-Claim-Groups"),
			Department: r.Header.Get("X-Pomerium-Claim-Department"), SessionID: claims.SID,
		})
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func TestSplitServices(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping split-service integration test in short mode")
	}

	certDir := filepath.Join(testutil.ModRoot(), "internal", "testenv", "certs")
	caBytes, err := os.ReadFile(filepath.Join(certDir, "ca.pem"))
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(caBytes))

	for _, flow := range []string{"stateful", "stateless"} {
		t.Run(flow, func(t *testing.T) {
			idp := mockidp.New(mockidp.Config{})
			c := &multiReplicaCluster{
				caPool: caPool, sharedKey: cryptutil.NewKey(), idp: idp, idpURL: idp.Start(t),
				upstream: newUpstreamRecorder(t),
			}
			c.setUser("alice@company.com", []string{"engineering", "admins"}, "engineering")
			c.setUser("bob@company.com", []string{"engineering"}, "product")

			tmpDir := t.TempDir()
			sharedKeyB64 := base64.StdEncoding.EncodeToString(c.sharedKey)
			cookieKeyB64 := cryptutil.NewBase64Key()

			allocPorts := func() []string {
				ports, err := netutil.AllocatePorts(4)
				require.NoError(t, err)
				return ports
			}
			dbPorts, authzPorts, authnPorts, proxyPorts := allocPorts(), allocPorts(), allocPorts(), allocPorts()
			dbURL := "https://databroker.localhost.pomerium.io:" + dbPorts[1]
			authzURL := "https://authorize.localhost.pomerium.io:" + authzPorts[1]
			authnURL := "https://authenticate.localhost.pomerium.io:" + authnPorts[0]
			routes := []map[string]any{
				{
					"from": "https://authenticate.localhost.pomerium.io", "to": authnURL,
					"allow_public_unauthenticated_access": true,
				},
				{
					"from": reportsOrigin, "to": c.upstream.srv.URL, "pass_identity_headers": true,
					"set_request_headers": map[string]string{"X-Test-Replica": "split-proxy"},
					"policy":              []map[string]any{{"allow": map[string]any{"or": []map[string]any{{"claim/groups": "engineering"}}}}},
				},
				{
					"from": financeOrigin, "to": c.upstream.srv.URL, "pass_identity_headers": true,
					"set_request_headers": map[string]string{"X-Test-Replica": "split-proxy"},
					"policy":              []map[string]any{{"allow": map[string]any{"or": []map[string]any{{"claim/groups": "admins"}}}}},
				},
			}

			startSvc := func(name string, ports []string) *pomeriumProc {
				dir := filepath.Join(tmpDir, name)
				require.NoError(t, os.MkdirAll(dir, 0o755))
				sockDir, err := os.MkdirTemp("/tmp", "pmr-") //nolint:usetesting // t.TempDir exceeds macOS sockaddr_un path limit
				require.NoError(t, err)
				t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

				cfg := map[string]any{
					"services": name, "address": "127.0.0.1:" + ports[0],
					"grpc_address": "127.0.0.1:" + ports[1], "grpc_insecure": false,
					"envoy_admin_address": "127.0.0.1:" + ports[2], "health_check_addr": "127.0.0.1:" + ports[3],
					"autocert": false, "log_level": "info", "proxy_log_level": "warn",
					"certificate_file": filepath.Join(certDir, "trusted.pem"), "certificate_key_file": filepath.Join(certDir, "trusted-key.pem"),
					"certificate_authority_file": filepath.Join(certDir, "ca.pem"),
					"shared_secret":              sharedKeyB64, "cookie_secret": cookieKeyB64,
					"databroker_storage_type":           config.StorageInMemoryName,
					"authenticate_service_url":          "https://authenticate.localhost.pomerium.io",
					"authenticate_internal_service_url": authnURL,
					"authorize_service_url":             authzURL,
					"databroker_service_url":            dbURL,
					"idp_provider":                      "oidc", "idp_provider_url": c.idpURL,
					"idp_client_id": "test-client", "idp_client_secret": "test-secret",
					"idp_scopes": []string{"openid", "profile", "email", "groups"},
					"routes":     routes,
				}
				if name == "proxy" {
					cfg["codec_type"] = "http3"
				}
				cfgPath := filepath.Join(dir, "config.yaml")
				bs, err := yaml.Marshal(cfg)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(cfgPath, bs, 0o600))

				p := &pomeriumProc{
					t: t, name: name, dir: dir, sockDir: sockDir, cfgPath: cfgPath,
					proxyAddr: "127.0.0.1:" + ports[0], grpcAddr: "127.0.0.1:" + ports[1], healthAddr: "127.0.0.1:" + ports[3],
					extraEnv: []string{"DEBUG_FORCE_AUTHENTICATE_FLOW=" + flow},
				}
				t.Cleanup(p.stop)
				p.start()
				return p
			}

			_ = startSvc("databroker", dbPorts)
			authz := startSvc("authorize", authzPorts)
			authn := startSvc("authenticate", authnPorts)
			proxy := startSvc("proxy", proxyPorts)

			healthCmd := health.BuildHealthCommand()
			healthCmd.SetArgs([]string{"--health-addr", proxy.healthAddr})
			require.NoError(t, healthCmd.ExecuteContext(t.Context()))

			signIn := func(email, startURL string) *replicaClient {
				client := c.newClient(t, proxy.proxyAddr, nil)
				res, body := c.get(t, client, startURL, "text/html")
				require.Equal(t, http.StatusOK, res.StatusCode, "body=%s\nauthn logs:\n%s\nauthz logs:\n%s", string(body), authn.dumpLogs(), authz.dumpLogs())
				require.True(t, strings.HasPrefix(res.Request.URL.String(), c.idpURL+"/oidc/auth"), "expected IdP redirect, got %s", res.Request.URL)
				postRes, err := client.http.PostForm(res.Request.URL.String(), url.Values{"email": {email}})
				require.NoError(t, err)
				_, _ = io.ReadAll(postRes.Body)
				postRes.Body.Close()
				require.Equal(t, http.StatusOK, postRes.StatusCode)
				return client
			}

			alice := signIn("alice@company.com", reportsOrigin+"/split-a")
			repA := c.mustGetApp(t, alice, reportsOrigin+"/split-a-verify")
			assert.Equal(t, "split-proxy", repA.Replica)
			require.NotEmpty(t, repA.SessionID)

			res, _ := c.get(t, alice, financeOrigin+"/split-b", "text/html")
			require.Equal(t, http.StatusOK, res.StatusCode)
			repB := c.mustGetApp(t, alice, financeOrigin+"/split-b-verify")
			assert.Equal(t, "split-proxy", repB.Replica)
			require.NotEmpty(t, repB.SessionID)
			if flow == "stateless" {
				assert.NotEqual(t, repA.SessionID, repB.SessionID)
			} else {
				assert.Equal(t, repA.SessionID, repB.SessionID)
			}

			proxyUDP, err := net.ResolveUDPAddr("udp", proxy.proxyAddr)
			require.NoError(t, err)
			udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
			require.NoError(t, err)
			t.Cleanup(func() { _ = udpConn.Close() })
			h3rt := &http3.Transport{
				TLSClientConfig: &tls.Config{RootCAs: caPool, NextProtos: []string{http3.NextProtoH3}},
				QUICConfig:      &quic.Config{HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 10 * time.Second},
				Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
					return quic.Dial(ctx, udpConn, proxyUDP, tlsCfg, cfg)
				},
			}
			t.Cleanup(func() { _ = h3rt.Close() })
			h3Req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, reportsOrigin+"/split-h3", nil)
			require.NoError(t, err)
			h3Req.Header.Set("Accept", "application/json")
			h3Res, err := (&http.Client{Transport: h3rt, Jar: alice.jar, Timeout: 10 * time.Second}).Do(h3Req)
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, h3Res.Body)
			h3Res.Body.Close()
			assert.Equal(t, http.StatusOK, h3Res.StatusCode)
			assert.Equal(t, 3, h3Res.ProtoMajor)

			bob := signIn("bob@company.com", reportsOrigin+"/split-bob")
			denyPath := "/split-bob-deny-" + uuid.NewString()
			denyRes, _ := c.get(t, bob, financeOrigin+denyPath, "text/html")
			assert.Equal(t, http.StatusForbidden, denyRes.StatusCode)
			assert.Contains(t, denyRes.Header.Get("Content-Type"), "text/html")
			_, hit := c.upstream.seen.Load(denyPath)
			assert.False(t, hit)

			var apiJWT atomic.Value
			cbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tok := r.URL.Query().Get(urlutil.QueryPomeriumJWT)
				if tok == "" {
					http.Error(w, "missing pomerium_jwt", http.StatusBadRequest)
					return
				}
				apiJWT.Store(tok)
				http.Redirect(w, r, reportsOrigin+"/split-api-done", http.StatusFound)
			}))
			defer cbSrv.Close()

			apiClient := c.newClient(t, proxy.proxyAddr, nil)
			loginEndpoint := reportsOrigin + endpoints.PathPomeriumAPILogin + "?" + url.Values{urlutil.QueryRedirectURI: {cbSrv.URL}}.Encode()
			apiRes, apiBody := c.get(t, apiClient, loginEndpoint, "application/json")
			require.Equal(t, http.StatusOK, apiRes.StatusCode, string(apiBody))
			loginURL, err := url.Parse(strings.TrimSpace(string(apiBody)))
			require.NoError(t, err)
			require.Equal(t, "authenticate.localhost.pomerium.io", loginURL.Hostname())
			res, _ = c.get(t, apiClient, loginURL.String(), "text/html")
			require.Equal(t, http.StatusOK, res.StatusCode)
			postRes, err := apiClient.http.PostForm(res.Request.URL.String(), url.Values{"email": {"alice@company.com"}})
			require.NoError(t, err)
			_, _ = io.ReadAll(postRes.Body)
			postRes.Body.Close()
			require.Equal(t, http.StatusOK, postRes.StatusCode)
			assert.NotEmpty(t, apiJWT.Load())
		})
	}
}
