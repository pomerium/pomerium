package authorize_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/moby/spdystream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tck3s "github.com/testcontainers/testcontainers-go/modules/k3s"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/internal/testenv/values"
)

const busyboxImage = "registry.k8s.io/e2e-test-images/busybox:1.36.1-1"

func TestKubernetesImpersonation_K3s(t *testing.T) {
	gateExclusiveIntegrationTest(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	k3sCtr, err := tck3s.Run(dockerContext(ctx), k3sImage)
	require.NoError(t, err, "failed to start k3s testcontainer")
	t.Cleanup(func() {
		_ = k3sCtr.Terminate(dockerContext(context.Background()))
	})

	host, err := k3sCtr.Host(dockerContext(ctx))
	require.NoError(t, err)
	port, err := k3sCtr.MappedPort(dockerContext(ctx), "6443/tcp")
	require.NoError(t, err)
	apiServerURL := "https://" + net.JoinHostPort(host, port.Port())
	caData := kubectl(ctx, t, k3sCtr, "config", "view", "--raw",
		"-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}")

	// exec is granted to the impersonated group only, never to Pomerium's service account
	kubectl(ctx, t, k3sCtr, "create", "serviceaccount", "pomerium")
	kubectl(ctx, t, k3sCtr, "create", "clusterrole", "impersonator",
		"--verb=impersonate", "--resource=users,groups")
	kubectl(ctx, t, k3sCtr, "create", "clusterrolebinding", "pomerium-impersonator",
		"--clusterrole=impersonator", "--serviceaccount=default:pomerium")
	kubectl(ctx, t, k3sCtr, "create", "role", "exec", "--verb=get,create", "--resource=pods/exec")
	kubectl(ctx, t, k3sCtr, "create", "rolebinding", "exec", "--role=exec", "--group=group2")
	saToken := kubectl(ctx, t, k3sCtr, "create", "token", "pomerium", "--duration=1h")

	kubectl(ctx, t, k3sCtr, "wait", "--for=create", "serviceaccount/default", "--timeout=2m")
	kubectl(ctx, t, k3sCtr, "run", "target", "--image="+busyboxImage, "--restart=Never",
		"--command", "--", "sleep", "3600")

	env := testenv.New(t)
	env.Add(scenarios.NewIDP([]*scenarios.User{{
		Email:  "user@example.com",
		Claims: map[string]any{"groups": []string{"group1", "group2"}},
	}}))
	up := upstreams.HTTP(nil, upstreams.WithDisplayName("KubernetesClient"))
	route := up.Route().
		From(env.SubdomainURL("kubernetes")).
		To(values.Const(apiServerURL)).
		Policy(func(p *config.Policy) {
			p.AllowAnyAuthenticatedUser = true
			p.KubernetesServiceAccountToken = saToken
			p.TLSCustomCA = caData
		})
	env.AddUpstream(up)
	env.Start()
	snippets.WaitStartupComplete(env)

	// later requests on this route reuse the session from this login
	resp, err := up.Get(route, upstreams.AuthenticateAs("user@example.com"), upstreams.Path("/version"))
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	t.Run("impersonated identity", func(t *testing.T) {
		resp, err := up.Post(route,
			upstreams.Path("/apis/authentication.k8s.io/v1/selfsubjectreviews"),
			upstreams.Body(map[string]string{
				"apiVersion": "authentication.k8s.io/v1",
				"kind":       "SelfSubjectReview",
			}))
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusCreated, resp.StatusCode, "body: %s", body)

		var review struct {
			Status struct {
				UserInfo struct {
					Username string   `json:"username"`
					Groups   []string `json:"groups"`
				} `json:"userInfo"`
			} `json:"status"`
		}
		require.NoError(t, json.Unmarshal(body, &review))
		assert.Equal(t, "user@example.com", review.Status.UserInfo.Username)
		assert.ElementsMatch(t, []string{"group1", "group2", "system:authenticated"},
			review.Status.UserInfo.Groups)
	})

	kubectl(ctx, t, k3sCtr, "wait", "--for=condition=Ready", "pod/target", "--timeout=5m")
	execPath := upstreams.Path("/api/v1/namespaces/default/pods/target/exec")
	execQuery := upstreams.Query(url.Values{"command": {"echo", "hello"}, "stdout": {"true"}})
	type execStatus struct {
		Status string `json:"status"`
	}

	t.Run("exec over websocket", func(t *testing.T) {
		var stdout bytes.Buffer
		var status execStatus
		const stdoutStream, statusStream = 1, 3
		err := up.DialWS(route, func(conn *websocket.Conn) error {
			for {
				_, msg, err := conn.ReadMessage()
				if err != nil {
					return err
				}
				if len(msg) == 0 {
					continue
				}
				switch msg[0] {
				case stdoutStream:
					stdout.Write(msg[1:])
				case statusStream:
					return json.Unmarshal(msg[1:], &status)
				}
			}
		}, execPath, execQuery,
			upstreams.DialerHook(func(d *websocket.Dialer, u *url.URL) (*websocket.Dialer, *url.URL) {
				d.Subprotocols = []string{"v5.channel.k8s.io"}
				return d, u
			}))
		require.NoError(t, err)
		assert.Equal(t, "hello\n", stdout.String())
		assert.Equal(t, "Success", status.Status)
	})

	t.Run("exec over SPDY", func(t *testing.T) {
		resp, err := up.Post(route, execPath, execQuery,
			upstreams.Headers(map[string]string{
				"Connection":                "Upgrade",
				"Upgrade":                   "SPDY/3.1",
				"X-Stream-Protocol-Version": "v4.channel.k8s.io",
			}),
			upstreams.ClientHook(http1Client))
		require.NoError(t, err)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("status %d, body: %s", resp.StatusCode, body)
		}
		require.Equal(t, "v4.channel.k8s.io", resp.Header.Get("X-Stream-Protocol-Version"))

		tunnel := resp.Body.(io.ReadWriteCloser)
		conn, err := spdystream.NewConnection(upstreams.NewRWConn(tunnel, tunnel), false)
		require.NoError(t, err)
		defer conn.Close()
		go conn.Serve(spdystream.NoOpStreamHandler)
		// the server runs the command only once every stream it expects exists
		createStream := func(streamType string) *spdystream.Stream {
			headers := http.Header{}
			headers.Set("streamType", streamType)
			stream, err := conn.CreateStream(headers, nil, false)
			require.NoError(t, err)
			return stream
		}
		statusStream := createStream("error")
		stdoutStream := createStream("stdout")

		stdout, err := io.ReadAll(stdoutStream)
		require.NoError(t, err)
		statusJSON, err := io.ReadAll(statusStream)
		require.NoError(t, err)
		var status execStatus
		require.NoError(t, json.Unmarshal(statusJSON, &status), "status: %s", statusJSON)
		assert.Equal(t, "hello\n", string(stdout))
		assert.Equal(t, "Success", status.Status)
	})
}

// SPDY upgrades can't be sent over HTTP/2.
func http1Client(c *http.Client) *http.Client {
	tr := c.Transport.(*upstreams.Transport).Base.Clone()
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	return &http.Client{Transport: tr, Jar: c.Jar}
}
