//go:build !windows

package authorize_test

import (
	"bytes"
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
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace/noop"
	"golang.org/x/net/publicsuffix"
	"gopkg.in/yaml.v3"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/internal/testutil/mockidp"
	"github.com/pomerium/pomerium/pkg/cmd/pomerium"
	"github.com/pomerium/pomerium/pkg/contextutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/envoy/files"
	"github.com/pomerium/pomerium/pkg/grpc"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/netutil"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

const (
	subprocessConfigEnv  = "POMERIUM_TEST_SUBPROCESS_CONFIG"
	startupBudget        = 60 * time.Second
	convergenceBudget    = 30 * time.Second
	convergencePollDelay = 100 * time.Millisecond
	reportsOrigin        = "https://reports.localhost.pomerium.io"
	financeOrigin        = "https://finance.localhost.pomerium.io"
)

func TestMain(m *testing.M) {
	if cfgPath := os.Getenv(subprocessConfigEnv); cfgPath != "" {
		sigCtx := contextutil.SetupSignals(context.Background())
		ctx := trace.NewContext(sigCtx, trace.NoopClient{})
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

				// Warm both replicas' authorization caches.
				c.assertPairReaches(t, aliceA, aliceB, reportsOrigin+"/warm")
				c.assertPairReaches(t, bobA, bobB, reportsOrigin+"/bob-warm")

				// Snapshot pre-logout cookies so cookie deletion alone cannot pass.
				staleA := c.cloneCookies(t, aliceA, c.replicaA.proxyAddr)
				staleB := c.cloneCookies(t, aliceB, c.replicaB.proxyAddr)

				signOutAt := c.signOut(t, aliceA, reportsOrigin)

				// Replica A must stop allowing access immediately.
				probeA := uuid.NewString()
				resA := c.doJSON(t, staleA, reportsOrigin+"/after-logout-a/"+probeA)
				assert.Equal(t, http.StatusUnauthorized, resA.StatusCode, "replica A must deny immediately after sign-out")
				assert.Empty(t, c.upstream.requestsWith(probeA))

				// Warm replica B must converge within 30s.
				dialsBefore := staleB.dials.Load()
				elapsed := c.waitStatus(t, signOutAt, staleB, reportsOrigin+"/poll-logout-b", http.StatusUnauthorized, "replica B still allowed pre-logout cookie")
				t.Logf("[%s] logout convergence on warm replica B: %s", b.name, elapsed)

				// Prove the denied request reached replica B and never reached upstream.
				probeB := uuid.NewString()
				resB := c.doJSON(t, staleB, reportsOrigin+"/after-logout-b/"+probeB)
				assert.Equal(t, http.StatusUnauthorized, resB.StatusCode)
				assert.Greater(t, staleB.dials.Load(), dialsBefore, "probe must dial replica B")
				require.NotEmpty(t, resB.RequestID)
				assert.Eventually(t, func() bool {
					return strings.Contains(c.replicaB.dumpLogs(), resB.RequestID)
				}, 5*time.Second, 50*time.Millisecond, "replica B logs must contain request ID %s", resB.RequestID)
				assert.Empty(t, c.upstream.requestsWith(probeB))

				// Independent session stays valid on both replicas.
				c.assertPairReaches(t, bobA, bobB, reportsOrigin+"/bob-still")
			})

			t.Run("administrative revocation converges on both replicas", func(t *testing.T) {
				aliceA, aliceB := c.signInPair(t, "alice@company.com")
				bobA, bobB := c.signInPair(t, "bob@company.com")

				warmA := c.mustGetApp(t, aliceA, reportsOrigin+"/rev-warm-a")
				require.NotEmpty(t, warmA.SessionID)
				assert.Equal(t, "replica-b", c.mustGetApp(t, aliceB, reportsOrigin+"/rev-warm-b").Replica)

				revokedAt := time.Now()
				require.NoError(t, session.Delete(t.Context(), c.dbClient(t), warmA.SessionID))

				elA := c.waitStatus(t, revokedAt, aliceA, reportsOrigin+"/poll-rev-a", http.StatusUnauthorized, "replica A did not observe session delete")
				elB := c.waitStatus(t, revokedAt, aliceB, reportsOrigin+"/poll-rev-b", http.StatusUnauthorized, "replica B did not observe session delete")
				t.Logf("[%s] administrative revocation convergence: A=%s B=%s", b.name, elA, elB)

				probe := uuid.NewString()
				assert.Equal(t, http.StatusUnauthorized, c.doJSON(t, aliceA, reportsOrigin+"/rev-after-a/"+probe).StatusCode)
				assert.Equal(t, http.StatusUnauthorized, c.doJSON(t, aliceB, reportsOrigin+"/rev-after-b/"+probe).StatusCode)
				assert.Empty(t, c.upstream.requestsWith(probe))
				c.assertPairReaches(t, bobA, bobB, reportsOrigin+"/rev-bob")
			})

			t.Run("changed claims converge on both replicas", func(t *testing.T) {
				email := fmt.Sprintf("claims-%s@company.com", uuid.NewString()[:8])
				c.setUser(email, []string{"engineering", "admins"}, "engineering")
				clientA, clientB := c.signInPair(t, email)
				_, status := c.doHTML(t, clientA, http.MethodGet, financeOrigin+"/claims-sso", "")
				require.Equal(t, http.StatusOK, status)

				assert.Equal(t, "engineering", c.mustGetApp(t, clientA, reportsOrigin+"/claims-init-a").Department)
				assert.Equal(t, "engineering", c.mustGetApp(t, clientB, financeOrigin+"/claims-init-b").Department)

				// Remove one of two groups (leaving admins) and change department.
				changedAt := time.Now()
				c.setUser(email, []string{"admins"}, "research")

				elA := c.waitStatus(t, changedAt, clientA, reportsOrigin+"/claims-poll-a", http.StatusForbidden, "replica A still allowed reports after group removal")
				elB := c.waitStatus(t, changedAt, clientB, reportsOrigin+"/claims-poll-b", http.StatusForbidden, "replica B still allowed reports after group removal")
				t.Logf("[%s] changed claims convergence: A=%s B=%s", b.name, elA, elB)

				for _, check := range []struct {
					client  *replicaClient
					replica string
				}{{clientA, "replica-a"}, {clientB, "replica-b"}} {
					fin := c.mustGetApp(t, check.client, financeOrigin+"/claims-after")
					assert.Equal(t, check.replica, fin.Replica)
					assert.Equal(t, "research", fin.Department)
					assert.Equal(t, "admins", fin.Groups)
				}
			})

			t.Run("live policy withdrawal and restoration converge on both replicas", func(t *testing.T) {
				charlieA, charlieB := c.signInPair(t, "charlie@company.com")
				c.assertPairReaches(t, charlieA, charlieB, reportsOrigin+"/pol-init")

				withdrawnAt := time.Now()
				c.setReportsGroup("admins")
				wdA := c.waitStatus(t, withdrawnAt, charlieA, reportsOrigin+"/pol-wd-a", http.StatusForbidden, "replica A did not apply policy withdrawal")
				wdB := c.waitStatus(t, withdrawnAt, charlieB, reportsOrigin+"/pol-wd-b", http.StatusForbidden, "replica B did not apply policy withdrawal")

				probe := uuid.NewString()
				assert.Equal(t, http.StatusForbidden, c.doJSON(t, charlieA, reportsOrigin+"/pol-denied-a/"+probe).StatusCode)
				assert.Equal(t, http.StatusForbidden, c.doJSON(t, charlieB, reportsOrigin+"/pol-denied-b/"+probe).StatusCode)
				assert.Empty(t, c.upstream.requestsWith(probe))

				restoredAt := time.Now()
				c.setReportsGroup("engineering")
				rsA := c.waitStatus(t, restoredAt, charlieA, reportsOrigin+"/pol-rs-a", http.StatusOK, "replica A did not apply policy restoration")
				rsB := c.waitStatus(t, restoredAt, charlieB, reportsOrigin+"/pol-rs-b", http.StatusOK, "replica B did not apply policy restoration")
				t.Logf("[%s] live policy convergence: withdraw A=%s B=%s; restore A=%s B=%s", b.name, wdA, wdB, rsA, rsB)
			})

			if b.persistent {
				t.Run("persistent restart and outage recovery", func(t *testing.T) {
					aliceA, aliceB := c.signInPair(t, "alice@company.com")
					bobA, bobB := c.signInPair(t, "bob@company.com")

					warmAlice := c.mustGetApp(t, aliceA, reportsOrigin+"/persist-alice-a")
					assert.Equal(t, "replica-b", c.mustGetApp(t, aliceB, reportsOrigin+"/persist-alice-b").Replica)
					assert.Equal(t, "replica-b", c.mustGetApp(t, bobB, reportsOrigin+"/persist-bob-b").Replica)

					// Sign out Bob before the outage and wait for B to converge.
					staleBobB := c.cloneCookies(t, bobB, c.replicaB.proxyAddr)
					bobSignOutAt := c.signOut(t, bobA, reportsOrigin)
					c.waitStatus(t, bobSignOutAt, staleBobB, reportsOrigin+"/persist-bob-poll", http.StatusUnauthorized, "replica B did not converge on Bob sign-out")

					// Stop databroker to simulate a temporary outage, then restart it
					// on the same storage and restart replica B for cold-cache recovery.
					c.databroker.stop()
					outageCtx, cancelOutage := context.WithTimeout(t.Context(), 2*time.Second)
					_, outageErr := session.Get(outageCtx, c.dbClient(t), warmAlice.SessionID)
					cancelOutage()
					require.Error(t, outageErr, "databroker must be unreachable during outage")

					c.databroker.start()
					c.replicaB.stop()
					c.replicaB.start()

					c.waitStatus(t, time.Now(), aliceB, reportsOrigin+"/persist-alice-after-b", http.StatusOK, "replica B did not recover Alice after persistent restart")
					assert.Equal(t, "replica-a", c.mustGetApp(t, aliceA, reportsOrigin+"/persist-alice-after-a").Replica)
					assert.Equal(t, http.StatusUnauthorized, c.doJSON(t, staleBobB, reportsOrigin+"/persist-bob-after-b").StatusCode)

					// Post-outage sign-out on A must still converge on B.
					staleAliceB := c.cloneCookies(t, aliceB, c.replicaB.proxyAddr)
					aliceSignOutAt := c.signOut(t, aliceA, reportsOrigin)
					el := c.waitStatus(t, aliceSignOutAt, staleAliceB, reportsOrigin+"/persist-alice-logout-b", http.StatusUnauthorized, "replica B did not converge on Alice sign-out after recovery")
					t.Logf("[%s] post-outage logout convergence on replica B: %s", b.name, el)
				})
			}
		})
	}
}

// --- Multi-replica harness ---

type multiReplicaCluster struct {
	t            *testing.T
	tmpDir       string
	certDir      string
	caPool       *x509.CertPool
	sharedKey    []byte
	cookieKeyB64 string
	storageType  string
	storageDSN   string
	reportsGroup string

	idp        *mockidp.IDP
	idpURL     string
	upstream   *upstreamRecorder
	databroker *pomeriumProc
	replicaA   *pomeriumProc
	replicaB   *pomeriumProc
}

func newMultiReplicaCluster(t *testing.T, storageType, storageDSN string) *multiReplicaCluster {
	t.Helper()

	certDir := filepath.Join(testutil.ModRoot(), "integration", "tpl", "files")
	caBytes, err := os.ReadFile(filepath.Join(certDir, "ca.pem"))
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(caBytes))

	idp := mockidp.New(mockidp.Config{AccessTokenLifetime: 2 * time.Second})
	c := &multiReplicaCluster{
		t:            t,
		tmpDir:       t.TempDir(),
		certDir:      certDir,
		caPool:       caPool,
		sharedKey:    cryptutil.NewKey(),
		cookieKeyB64: cryptutil.NewBase64Key(),
		storageType:  storageType,
		storageDSN:   storageDSN,
		reportsGroup: "engineering",
		idp:          idp,
		idpURL:       idp.Start(t),
		upstream:     newUpstreamRecorder(t),
	}
	c.setUser("alice@company.com", []string{"engineering", "admins"}, "engineering")
	c.setUser("bob@company.com", []string{"engineering"}, "product")
	c.setUser("charlie@company.com", []string{"engineering"}, "engineering")

	c.databroker = c.newProc("databroker", func(p *pomeriumProc) map[string]any {
		return c.procConfig(p, "", "databroker", "")
	})
	c.databroker.start()

	dbURL := "http://" + c.databroker.grpcAddr
	c.replicaA = c.newProc("replica-a", func(p *pomeriumProc) map[string]any {
		return c.procConfig(p, "replica-a", "authenticate,authorize,proxy", dbURL)
	})
	c.replicaB = c.newProc("replica-b", func(p *pomeriumProc) map[string]any {
		return c.procConfig(p, "replica-b", "authenticate,authorize,proxy", dbURL)
	})
	c.replicaA.start()
	c.replicaB.start()
	return c
}

func (c *multiReplicaCluster) setUser(email string, groups []string, department string) {
	c.idp.SetUser(&mockidp.User{
		Email:  email,
		Claims: map[string]any{"groups": slices.Clone(groups), "department": department},
	})
}

func (c *multiReplicaCluster) procConfig(p *pomeriumProc, replicaName, services, dbURL string) map[string]any {
	cfg := map[string]any{
		"services":                   services,
		"address":                    p.proxyAddr,
		"grpc_address":               p.grpcAddr,
		"grpc_insecure":              true,
		"envoy_admin_address":        p.adminAddr,
		"health_check_addr":          p.healthAddr,
		"autocert":                   false,
		"log_level":                  "info",
		"proxy_log_level":            "warn",
		"certificate_file":           filepath.Join(c.certDir, "trusted.pem"),
		"certificate_key_file":       filepath.Join(c.certDir, "trusted-key.pem"),
		"certificate_authority_file": filepath.Join(c.certDir, "ca.pem"),
		"shared_secret":              base64.StdEncoding.EncodeToString(c.sharedKey),
		"cookie_secret":              c.cookieKeyB64,
		"authenticate_service_url":   "https://authenticate.localhost.pomerium.io",
		"idp_provider":               "oidc",
		"idp_provider_url":           c.idpURL,
		"idp_client_id":              "test-client",
		"idp_client_secret":          "test-secret",
		"idp_scopes":                 []string{"openid", "profile", "email", "groups", "offline_access"},
	}
	if dbURL == "" {
		cfg["databroker_storage_type"] = c.storageType
		if c.storageDSN != "" {
			cfg["databroker_storage_connection_string"] = c.storageDSN
		}
		return cfg
	}
	cfg["databroker_service_url"] = dbURL
	cfg["jwt_claims_headers"] = map[string]string{
		"X-Pomerium-Claim-Email":      "email",
		"X-Pomerium-Claim-Groups":     "groups",
		"X-Pomerium-Claim-Department": "department",
	}
	route := func(host, app, group string) map[string]any {
		return map[string]any{
			"from":                  host,
			"to":                    c.upstream.srv.URL,
			"pass_identity_headers": true,
			"set_request_headers":   map[string]string{"X-Test-Replica": replicaName, "X-Test-App": app},
			"policy":                []map[string]any{{"allow": map[string]any{"or": []map[string]any{{"claim/groups": group}}}}},
		}
	}
	cfg["routes"] = []map[string]any{
		route(reportsOrigin, "reports", c.reportsGroup),
		route(financeOrigin, "finance", "admins"),
	}
	return cfg
}

func (c *multiReplicaCluster) setReportsGroup(group string) {
	c.reportsGroup = group
	c.replicaA.rewriteConfig()
	c.replicaB.rewriteConfig()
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
		Jar:     jar,
		Timeout: 10 * time.Second,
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

func (c *multiReplicaCluster) doHTML(t *testing.T, client *replicaClient, method, rawURL, formBody string) (*url.URL, int) {
	t.Helper()
	var body io.Reader
	if formBody != "" {
		body = strings.NewReader(formBody)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, rawURL, body)
	require.NoError(t, err)
	req.Header.Set("Accept", "text/html")
	if formBody != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := client.http.Do(req)
	require.NoError(t, err)
	_, _ = io.ReadAll(res.Body)
	res.Body.Close()
	return res.Request.URL, res.StatusCode
}

func (c *multiReplicaCluster) signInPair(t *testing.T, email string) (*replicaClient, *replicaClient) {
	t.Helper()
	clientA := c.newClient(t, c.replicaA.proxyAddr, nil)
	finalURL, status := c.doHTML(t, clientA, http.MethodGet, reportsOrigin+"/signin", "")
	require.Equal(t, http.StatusOK, status)
	require.True(t, strings.HasPrefix(finalURL.String(), c.idpURL+"/oidc/auth"), "expected redirect to mock IdP, got %s", finalURL)

	_, status = c.doHTML(t, clientA, http.MethodPost, finalURL.String(), url.Values{"email": {email}}.Encode())
	require.Equal(t, http.StatusOK, status, "login completion failed")
	return clientA, c.newClient(t, c.replicaB.proxyAddr, clientA.jar)
}

func (c *multiReplicaCluster) signOut(t *testing.T, client *replicaClient, origin string) time.Time {
	t.Helper()
	_, status := c.doHTML(t, client, http.MethodGet, origin+"/.pomerium/sign_out", "")
	require.Less(t, status, 400, "sign-out failed: %d", status)
	return time.Now()
}

type jsonProbeResult struct {
	StatusCode int
	RequestID  string
	Body       []byte
}

func (c *multiReplicaCluster) doJSON(t *testing.T, client *replicaClient, rawURL string) jsonProbeResult {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "application/json")
	noRedirect := *client.http
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := noRedirect.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()

	reqID := res.Header.Get("X-Request-Id")
	if reqID == "" {
		var p struct {
			RequestID string `json:"request_id"`
		}
		if json.Unmarshal(body, &p) == nil {
			reqID = p.RequestID
		}
	}
	return jsonProbeResult{StatusCode: res.StatusCode, RequestID: reqID, Body: body}
}

func (c *multiReplicaCluster) mustGetApp(t *testing.T, client *replicaClient, rawURL string) upstreamEcho {
	t.Helper()
	res := c.doJSON(t, client, rawURL)
	require.Equal(t, http.StatusOK, res.StatusCode, "GET %s failed: %s", rawURL, string(res.Body))
	var echo upstreamEcho
	require.NoError(t, json.Unmarshal(res.Body, &echo), "invalid JSON: %s", string(res.Body))
	return echo
}

func (c *multiReplicaCluster) assertPairReaches(t *testing.T, clientA, clientB *replicaClient, path string) {
	t.Helper()
	assert.Equal(t, "replica-a", c.mustGetApp(t, clientA, path+"-a").Replica)
	assert.Equal(t, "replica-b", c.mustGetApp(t, clientB, path+"-b").Replica)
}

func (c *multiReplicaCluster) waitStatus(t *testing.T, startedAt time.Time, client *replicaClient, rawURL string, want int, desc string) time.Duration {
	t.Helper()
	deadline := startedAt.Add(convergenceBudget)
	for {
		if c.doJSON(t, client, rawURL).StatusCode == want {
			return time.Since(startedAt)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s (elapsed %s, budget %s)", desc, time.Since(startedAt).Round(time.Millisecond), convergenceBudget)
		}
		time.Sleep(convergencePollDelay)
	}
}

type pomeriumProc struct {
	t           *testing.T
	name        string
	dir         string
	sockDir     string
	cfgPath     string
	proxyAddr   string
	grpcAddr    string
	adminAddr   string
	healthAddr  string
	buildConfig func(*pomeriumProc) map[string]any

	mu   sync.Mutex
	cmd  *exec.Cmd
	logs bytes.Buffer
}

func (c *multiReplicaCluster) newProc(name string, buildConfig func(*pomeriumProc) map[string]any) *pomeriumProc {
	c.t.Helper()
	ports, err := netutil.AllocatePorts(4)
	require.NoError(c.t, err)
	dir := filepath.Join(c.tmpDir, name)
	require.NoError(c.t, os.MkdirAll(dir, 0o755))
	// Keep UNIX socket paths under macOS's 104-byte sockaddr_un limit.
	sockDir, err := os.MkdirTemp("/tmp", "pmr-")
	require.NoError(c.t, err)
	c.t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	p := &pomeriumProc{
		t:           c.t,
		name:        name,
		dir:         dir,
		sockDir:     sockDir,
		cfgPath:     filepath.Join(dir, "config.yaml"),
		proxyAddr:   "127.0.0.1:" + ports[0],
		grpcAddr:    "127.0.0.1:" + ports[1],
		adminAddr:   "127.0.0.1:" + ports[2],
		healthAddr:  "127.0.0.1:" + ports[3],
		buildConfig: buildConfig,
	}
	p.rewriteConfig()
	c.t.Cleanup(p.stop)
	return p
}

func (p *pomeriumProc) rewriteConfig() {
	p.t.Helper()
	bs, err := yaml.Marshal(p.buildConfig(p))
	require.NoError(p.t, err)
	tmp := p.cfgPath + ".tmp"
	require.NoError(p.t, os.WriteFile(tmp, bs, 0o600))
	require.NoError(p.t, os.Rename(tmp, p.cfgPath))
}

func (p *pomeriumProc) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.logs.Write(b)
}

func (p *pomeriumProc) start() {
	p.t.Helper()
	p.mu.Lock()
	exe, err := os.Executable()
	require.NoError(p.t, err)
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
	cmd.Stdout, cmd.Stderr = p, p
	require.NoError(p.t, cmd.Start())
	p.cmd = cmd
	p.mu.Unlock()

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	client := &http.Client{Timeout: time.Second}
	lastReadyz := "no response"
	for deadline := time.Now().Add(startupBudget); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		select {
		case err := <-exited:
			p.t.Fatalf("pomerium %s exited before ready (%v)\nlogs:\n%s", p.name, err, p.dumpLogs())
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
			go func() { <-exited }()
			return
		}
		lastReadyz = fmt.Sprintf("HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(body)))
	}
	p.t.Fatalf("pomerium %s did not become ready within %s (last /readyz: %s)\nlogs:\n%s", p.name, startupBudget, lastReadyz, p.dumpLogs())
}

func (p *pomeriumProc) stop() {
	p.mu.Lock()
	cmd := p.cmd
	p.cmd = nil
	p.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	// Signal the whole process group so Envoy exits cleanly with Pomerium before restart.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if syscall.Kill(-cmd.Process.Pid, 0) != nil {
			return
		}
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

func (p *pomeriumProc) dumpLogs() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.logs.String()
}

// --- Upstream application recorder ---

type upstreamEcho struct {
	Replica    string `json:"replica"`
	Groups     string `json:"groups"`
	Department string `json:"department"`
	SessionID  string `json:"sid"`
}

type upstreamRecorder struct {
	srv     *httptest.Server
	mu      sync.Mutex
	journal []string
}

func newUpstreamRecorder(t *testing.T) *upstreamRecorder {
	t.Helper()
	u := &upstreamRecorder{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.journal = append(u.journal, fmt.Sprintf("%s %s %s", r.Method, r.Header.Get("X-Test-Replica"), r.URL.RequestURI()))
		u.mu.Unlock()

		var sid string
		if rawJWT := r.Header.Get("X-Pomerium-Jwt-Assertion"); rawJWT != "" {
			if tok, err := jwt.ParseSigned(rawJWT, []jose.SignatureAlgorithm{jose.ES256, jose.RS256}); err == nil {
				var claims struct {
					SID string `json:"sid"`
				}
				_ = tok.UnsafeClaimsWithoutVerification(&claims)
				sid = claims.SID
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(upstreamEcho{
			Replica:    r.Header.Get("X-Test-Replica"),
			Groups:     r.Header.Get("X-Pomerium-Claim-Groups"),
			Department: r.Header.Get("X-Pomerium-Claim-Department"),
			SessionID:  sid,
		})
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstreamRecorder) requestsWith(id string) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []string
	for _, entry := range u.journal {
		if strings.Contains(entry, id) {
			out = append(out, entry)
		}
	}
	return out
}
