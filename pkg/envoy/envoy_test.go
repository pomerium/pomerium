package envoy

import (
	"context"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	stdatomic "sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/netutil"
)

func TestServer_waitForExit(t *testing.T) {
	t.Parallel()

	startCmd := func(t *testing.T, name string, args ...string) *exec.Cmd {
		t.Helper()
		cmd := exec.Command(name, args...)
		require.NoError(t, cmd.Start())
		return cmd
	}

	t.Run("unexpected non-zero exit", func(t *testing.T) {
		t.Parallel()
		srv := &Server{}
		err := srv.waitForExit(t.Context(), startCmd(t, "false"), new(stdatomic.Bool))
		assert.ErrorContains(t, err, "envoy: subprocess exited")
	})

	t.Run("unexpected clean exit", func(t *testing.T) {
		t.Parallel()
		srv := &Server{}
		err := srv.waitForExit(t.Context(), startCmd(t, "true"), new(stdatomic.Bool))
		assert.EqualError(t, err, "envoy: subprocess exited")
	})

	t.Run("retired old child after replacement", func(t *testing.T) {
		t.Parallel()
		srv := &Server{}
		oldCmd := startCmd(t, "sleep", "60")
		oldRetired := new(stdatomic.Bool)
		newCmd := startCmd(t, "sleep", "60")

		oldRetired.Store(true)
		require.NoError(t, oldCmd.Process.Kill())
		assert.NoError(t, srv.waitForExit(t.Context(), oldCmd, oldRetired))

		require.NoError(t, newCmd.Process.Kill())
		assert.ErrorContains(t, srv.waitForExit(t.Context(), newCmd, new(stdatomic.Bool)), "envoy: subprocess exited")
	})

	t.Run("parent cancellation before exit", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cmd := startCmd(t, "sleep", "60")
		cancel()
		require.NoError(t, cmd.Process.Kill())
		assert.NoError(t, (&Server{}).waitForExit(ctx, cmd, new(stdatomic.Bool)))
	})

	t.Run("handoff keeps active child on failed start and retires it on success", func(t *testing.T) {
		t.Parallel()
		srv := &Server{
			ServerOptions: ServerOptions{
				exitGracePeriod: 5 * time.Second,
				adminAddress:    *netutil.NewInternalAddressForUnixSocket(filepath.Join(t.TempDir(), "admin.sock")),
			},
			shutdownC: make(chan error, 1),
		}

		srv.mu.Lock()
		require.NoError(t, srv.startCommandLocked(t.Context(), exec.Command("sleep", "60")))
		cmd1, exited1, retired1 := srv.cmd, srv.cmdExited, srv.cmdRetired

		// A failed replacement Start must leave the still-running child active and owned.
		require.Error(t, srv.startCommandLocked(t.Context(), exec.Command("/nonexistent-envoy-binary")))
		assert.Same(t, cmd1, srv.cmd)
		assert.Equal(t, exited1, srv.cmdExited)
		assert.Same(t, retired1, srv.cmdRetired)
		assert.False(t, retired1.Load())

		// A successful replacement retires the predecessor and takes ownership.
		require.NoError(t, srv.startCommandLocked(t.Context(), exec.Command("sleep", "60")))
		cmd2, exited2, retired2 := srv.cmd, srv.cmdExited, srv.cmdRetired
		srv.mu.Unlock()

		assert.True(t, retired1.Load())
		assert.NotSame(t, cmd1, cmd2)
		assert.False(t, retired2.Load())

		require.NoError(t, cmd1.Process.Kill())
		<-exited1

		require.NoError(t, srv.Close())
		<-exited2
		assert.NoError(t, <-srv.shutdownC)
	})

	for _, tc := range []struct {
		name        string
		gracePeriod time.Duration
		wantErr     string
	}{
		{name: "graceful close", gracePeriod: 5 * time.Second},
		{name: "forced close", gracePeriod: -1, wantErr: "envoy forcefully terminated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd := startCmd(t, "sleep", "60")
			exited := make(chan struct{})
			retired := new(stdatomic.Bool)
			srv := &Server{
				ServerOptions: ServerOptions{
					exitGracePeriod: tc.gracePeriod,
					adminAddress:    *netutil.NewInternalAddressForUnixSocket(filepath.Join(t.TempDir(), "admin.sock")),
				},
				cmd:        cmd,
				cmdExited:  exited,
				cmdRetired: retired,
				shutdownC:  make(chan error, 1),
			}

			var waitErr error
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer close(exited)
				waitErr = srv.waitForExit(t.Context(), cmd, retired)
			}()

			require.NoError(t, srv.Close())
			wg.Wait()
			assert.NoError(t, waitErr)
			if tc.wantErr == "" {
				assert.NoError(t, <-srv.shutdownC)
			} else {
				assert.ErrorContains(t, <-srv.shutdownC, tc.wantErr)
			}
		})
	}
}

func TestServer_handleLogs(t *testing.T) {
	logFormatRE := regexp.MustCompile(`^[[]LOG_FORMAT[]](.*?)--(.*?)--(.*?)$`)
	line := "[LOG_FORMAT]debug--filter--[external/envoy/source/extensions/filters/listener/tls_inspector/tls_inspector.cc:78] tls inspector: new connection accepted"
	old := func(s string) string {
		msg := s
		parts := logFormatRE.FindStringSubmatch(s)
		if len(parts) == 4 {
			msg = parts[3]
		}
		return msg
	}
	srv := &Server{}
	expectedMsg := old(line)
	name, logLevel, gotMsg := srv.parseLog(line)
	if name != "filter" {
		t.Errorf("unexpected name, want filter, got: %s", name)
	}
	if logLevel != "debug" {
		t.Errorf("unexpected log level, want debug, got: %s", logLevel)
	}
	if gotMsg != expectedMsg {
		t.Errorf("unexpected msg, want %s, got: %s", expectedMsg, gotMsg)
	}
}

func Benchmark_handleLogs(b *testing.B) {
	line := `[LOG_FORMAT]debug--http--[external/envoy/source/common/http/conn_manager_impl.cc:781] [C25][S14758077654018620250] request headers complete (end_stream=false):\\n\\':authority\\', \\'enabled-ws-echo.localhost.pomerium.io\\'\\n\\':path\\', \\'/\\'\\n\\':method\\', \\'GET\\'\\n\\'upgrade\\', \\'websocket\\'\\n\\'connection\\', \\'upgrade\\'\\n\\'x-request-id\\', \\'30ac7726e0b9e00a9c9ab2bf66d692ac\\'\\n\\'x-real-ip\\', \\'172.17.0.1\\'\\n\\'x-forwarded-for\\', \\'172.17.0.1\\'\\n\\'x-forwarded-host\\', \\'enabled-ws-echo.localhost.pomerium.io\\'\\n\\'x-forwarded-port\\', \\'443\\'\\n\\'x-forwarded-proto\\', \\'https\\'\\n\\'x-scheme\\', \\'https\\'\\n\\'user-agent\\', \\'Go-http-client/1.1\\'\\n\\'sec-websocket-key\\', \\'4bh7+YFVzrJiblaSu/CVfg==\\'\\n\\'sec-websocket-version\\', \\'13\\'`
	rc := io.NopCloser(strings.NewReader(line))
	srv := &Server{}
	zerolog.SetGlobalLevel(zerolog.InfoLevel)

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		srv.handleLogs(b.Context(), rc)
	}
}
