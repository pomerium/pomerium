package envoy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/config/envoyconfig/filemgr"
	"github.com/pomerium/pomerium/pkg/netutil"
)

const (
	testEnvoyHelperModeEnv     = "POMERIUM_ENVOY_TEST_HELPER_MODE"
	testEnvoyHelperReadyDirEnv = "POMERIUM_ENVOY_TEST_HELPER_READY_DIR"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(testEnvoyHelperModeEnv); mode != "" {
		runTestEnvoyHelper(mode)
		return
	}
	os.Exit(m.Run())
}

func runTestEnvoyHelper(mode string) {
	sigC := make(chan os.Signal, 4)
	switch mode {
	case "signal-driven":
		signal.Notify(sigC, os.Interrupt, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGUSR2)
	case "ignore-shutdown":
		signal.Ignore(os.Interrupt, syscall.SIGTERM)
		signal.Notify(sigC, syscall.SIGUSR1, syscall.SIGUSR2)
	default:
		os.Exit(99)
	}

	if readyDir := os.Getenv(testEnvoyHelperReadyDirEnv); readyDir != "" {
		readyPath := filepath.Join(readyDir, strconv.Itoa(os.Getpid()))
		_ = os.WriteFile(readyPath, []byte("ready"), 0o600)
	}

	for sig := range sigC {
		switch sig {
		case os.Interrupt, syscall.SIGTERM, syscall.SIGUSR1:
			// Use syscall.Exit so -race builds do not incur TSan's 1s atexit_sleep_ms
			// delay in the stub child process when simulating an immediate exit(0).
			syscall.Exit(0)
		case syscall.SIGUSR2:
			syscall.Exit(42)
		}
	}
}

type unexpectedExitEvent struct {
	pid int
	err error
	at  time.Time
}

func newTestEnvoyServer(
	t *testing.T,
	mode string,
	opts ...ServerOption,
) (*Server, *config.Config, string, <-chan unexpectedExitEvent) {
	t.Helper()

	exePath, err := os.Executable()
	require.NoError(t, err)

	wd := t.TempDir()
	readyDir := t.TempDir()

	adminLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addrPort := netip.MustParseAddrPort(adminLn.Addr().String())
	adminAddr := netutil.NewInternalAddressForTCP(addrPort)

	adminMux := http.NewServeMux()
	adminMux.HandleFunc("/drain_listeners", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	adminMux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	adminSrv := &http.Server{Handler: adminMux}
	go func() {
		_ = adminSrv.Serve(adminLn)
	}()
	t.Cleanup(func() {
		_ = adminSrv.Close()
		_ = adminLn.Close()
	})

	events := make(chan unexpectedExitEvent, 16)
	options := ServerOptions{
		extraEnvVars: []string{
			testEnvoyHelperModeEnv + "=" + mode,
			testEnvoyHelperReadyDirEnv + "=" + readyDir,
		},
	}
	options.apply(opts...)

	builder := envoyconfig.New(
		"local-connect",
		"127.0.0.1:1111",
		"127.0.0.1:2222",
		"127.0.0.1:3333",
		"127.0.0.1:4444",
		filemgr.NewManager(),
		false,
	)

	srv := &Server{
		ServerOptions:        options,
		wd:                   wd,
		builder:              builder,
		envoyPath:            exePath,
		shutdownC:            make(chan error, 1),
		monitorProcessCancel: func() {},
		recordingServerDone:  make(chan struct{}, 1),
		onUnexpectedExit: func(_ context.Context, pid int, err error) {
			events <- unexpectedExitEvent{
				pid: pid,
				err: err,
				at:  time.Now(),
			}
		},
	}

	t.Cleanup(func() {
		_ = srv.Close()
	})

	cfg := config.New(&config.Options{
		LogLevel: config.LogLevelInfo,
	})
	cfg.EnvoyAdminInternalAddress = *adminAddr

	return srv, cfg, readyDir, events
}

func currentSubprocess(t *testing.T, srv *Server) (int, <-chan struct{}) {
	t.Helper()

	srv.mu.Lock()
	defer srv.mu.Unlock()
	require.NotNil(t, srv.cmd)
	require.NotNil(t, srv.cmd.Process)
	require.NotNil(t, srv.cmdExited)
	return srv.cmd.Process.Pid, srv.cmdExited
}

func waitForHelperReady(t *testing.T, readyDir string, pid int) {
	t.Helper()

	readyPath := filepath.Join(readyDir, strconv.Itoa(pid))
	require.Eventually(t, func() bool {
		_, err := os.Stat(readyPath)
		return err == nil
	}, 5*time.Second, 5*time.Millisecond, "helper subprocess %d did not become ready", pid)
}

func waitForChannelClosed(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()

	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(msg)
	}
}

func assertNoUnexpectedExit(t *testing.T, events <-chan unexpectedExitEvent, wait time.Duration) {
	t.Helper()

	select {
	case ev := <-events:
		t.Fatalf("unexpected exit handler fired unexpectedly for pid %d: %v", ev.pid, ev.err)
	case <-time.After(wait):
	}
}

func TestServer_SubprocessUnexpectedExit(t *testing.T) {
	t.Run("non-zero exit detected immediately", func(t *testing.T) {
		srv, cfg, readyDir, events := newTestEnvoyServer(t, "signal-driven")
		srv.onConfigChange(t.Context(), cfg)

		pid, exited := currentSubprocess(t, srv)
		waitForHelperReady(t, readyDir, pid)

		triggeredAt := time.Now()
		require.NoError(t, syscall.Kill(pid, syscall.SIGUSR2))

		select {
		case ev := <-events:
			assert.Equal(t, pid, ev.pid)
			assert.Less(t, ev.at.Sub(triggeredAt), 500*time.Millisecond,
				"unexpected exit should be detected promptly via cmd.Wait rather than 1s polling")
			var exitErr *exec.ExitError
			require.ErrorAs(t, ev.err, &exitErr)
			assert.Equal(t, 42, exitErr.ExitCode())
			assert.Contains(t, ev.err.Error(), "envoy: subprocess exited:")
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for unexpected exit handler")
		}
		waitForChannelClosed(t, exited, "exited channel did not close")
	})

	t.Run("signal kill detected immediately", func(t *testing.T) {
		srv, cfg, readyDir, events := newTestEnvoyServer(t, "signal-driven")
		srv.onConfigChange(t.Context(), cfg)

		pid, exited := currentSubprocess(t, srv)
		waitForHelperReady(t, readyDir, pid)

		triggeredAt := time.Now()
		require.NoError(t, syscall.Kill(pid, syscall.SIGKILL))

		select {
		case ev := <-events:
			assert.Equal(t, pid, ev.pid)
			assert.Less(t, ev.at.Sub(triggeredAt), 500*time.Millisecond)
			var exitErr *exec.ExitError
			require.ErrorAs(t, ev.err, &exitErr)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for unexpected exit handler")
		}
		waitForChannelClosed(t, exited, "exited channel did not close")
	})

	t.Run("exit code 0 detected cleanly", func(t *testing.T) {
		srv, cfg, readyDir, events := newTestEnvoyServer(t, "signal-driven")
		srv.onConfigChange(t.Context(), cfg)

		pid, exited := currentSubprocess(t, srv)
		waitForHelperReady(t, readyDir, pid)

		triggeredAt := time.Now()
		require.NoError(t, syscall.Kill(pid, syscall.SIGUSR1))

		select {
		case ev := <-events:
			assert.Equal(t, pid, ev.pid)
			assert.Less(t, ev.at.Sub(triggeredAt), 500*time.Millisecond)
			require.EqualError(t, ev.err, "envoy: subprocess exited")
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for unexpected exit handler")
		}
		waitForChannelClosed(t, exited, "exited channel did not close")
	})

	t.Run("canceled context suppresses unexpected exit", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		srv, cfg, readyDir, events := newTestEnvoyServer(t, "signal-driven")
		srv.onConfigChange(ctx, cfg)

		pid, exited := currentSubprocess(t, srv)
		waitForHelperReady(t, readyDir, pid)

		cancel()
		require.NoError(t, syscall.Kill(pid, syscall.SIGUSR2))
		waitForChannelClosed(t, exited, "exited channel did not close")

		assertNoUnexpectedExit(t, events, 100*time.Millisecond)
	})
}

func TestServer_SubprocessClose(t *testing.T) {
	t.Run("graceful shutdown", func(t *testing.T) {
		srv, cfg, readyDir, events := newTestEnvoyServer(
			t,
			"signal-driven",
			WithExitGracePeriod(5*time.Second),
		)
		srv.onConfigChange(t.Context(), cfg)

		pid, exited := currentSubprocess(t, srv)
		waitForHelperReady(t, readyDir, pid)

		require.NoError(t, srv.Close())

		// Close must have waited for the subprocess to exit before returning.
		select {
		case <-exited:
		default:
			t.Fatal("Close returned before subprocess exited")
		}

		// Graceful close closes shutdownC without sending a forced-termination error.
		shutdownErr, ok := <-srv.shutdownC
		assert.False(t, ok, "expected closed shutdownC without error, got %v", shutdownErr)

		// Second Close must be a safe no-op.
		require.NoError(t, srv.Close())

		assertNoUnexpectedExit(t, events, 100*time.Millisecond)
	})

	t.Run("forced kill after grace period", func(t *testing.T) {
		srv, cfg, readyDir, events := newTestEnvoyServer(
			t,
			"ignore-shutdown",
			WithExitGracePeriod(50*time.Millisecond),
		)
		srv.onConfigChange(t.Context(), cfg)

		pid, exited := currentSubprocess(t, srv)
		waitForHelperReady(t, readyDir, pid)

		require.NoError(t, srv.Close())

		select {
		case <-exited:
		default:
			t.Fatal("Close returned before killed subprocess exited")
		}

		shutdownErr, ok := <-srv.shutdownC
		require.True(t, ok)
		assert.ErrorContains(t, shutdownErr, "envoy forcefully terminated")

		assertNoUnexpectedExit(t, events, 100*time.Millisecond)
	})

	t.Run("concurrent Close and config update", func(t *testing.T) {
		srv, cfg1, readyDir, events := newTestEnvoyServer(
			t,
			"signal-driven",
			WithExitGracePeriod(2*time.Second),
		)
		srv.onConfigChange(t.Context(), cfg1)

		pid1, _ := currentSubprocess(t, srv)
		t.Cleanup(func() {
			_ = syscall.Kill(pid1, syscall.SIGKILL)
		})
		waitForHelperReady(t, readyDir, pid1)

		cfg2 := cfg1.Clone()
		cfg2.Options.LogLevel = config.LogLevelDebug

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			srv.onConfigChange(t.Context(), cfg2)
		}()
		go func() {
			defer wg.Done()
			<-start
			assert.NoError(t, srv.Close())
		}()
		close(start)
		wg.Wait()

		// After concurrent Close + onConfigChange both finish, no subprocess may remain tracked.
		srv.mu.Lock()
		assert.Nil(t, srv.cmd)
		srv.mu.Unlock()

		assertNoUnexpectedExit(t, events, 100*time.Millisecond)
	})
}

func TestServer_SubprocessConfigRestart(t *testing.T) {
	t.Run("old process exit ignored and replacement process monitored", func(t *testing.T) {
		srv, cfg1, readyDir, events := newTestEnvoyServer(t, "signal-driven")
		srv.onConfigChange(t.Context(), cfg1)

		pid1, exited1 := currentSubprocess(t, srv)
		t.Cleanup(func() {
			_ = syscall.Kill(pid1, syscall.SIGKILL)
		})
		waitForHelperReady(t, readyDir, pid1)

		// Trigger a configuration-driven restart by changing the log level.
		cfg2 := cfg1.Clone()
		cfg2.Options.LogLevel = config.LogLevelDebug
		srv.onConfigChange(t.Context(), cfg2)

		pid2, exited2 := currentSubprocess(t, srv)
		t.Cleanup(func() {
			_ = syscall.Kill(pid2, syscall.SIGKILL)
		})
		require.NotEqual(t, pid1, pid2)
		waitForHelperReady(t, readyDir, pid2)

		// On Linux, prepareRunEnvoyCommand releases the previous process for hot-reload
		// instead of killing it; terminate pid1 explicitly to simulate parent shutdown.
		if runtime.GOOS == "linux" {
			_ = syscall.Kill(pid1, syscall.SIGKILL)
		}
		waitForChannelClosed(t, exited1, "old subprocess did not exit after config restart")

		// Exiting the superseded process must not trigger the unexpected-exit handler.
		assertNoUnexpectedExit(t, events, 100*time.Millisecond)

		// An unexpected exit of the replacement process must fire the handler promptly.
		triggeredAt := time.Now()
		require.NoError(t, syscall.Kill(pid2, syscall.SIGUSR2))

		select {
		case ev := <-events:
			assert.Equal(t, pid2, ev.pid)
			assert.Less(t, ev.at.Sub(triggeredAt), 500*time.Millisecond)
			var exitErr *exec.ExitError
			require.ErrorAs(t, ev.err, &exitErr)
			assert.Equal(t, 42, exitErr.ExitCode())
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for replacement subprocess unexpected exit")
		}
		waitForChannelClosed(t, exited2, "replacement subprocess did not exit")
		assertNoUnexpectedExit(t, events, 50*time.Millisecond)
	})

	t.Run("repeated rapid restarts only monitor latest process", func(t *testing.T) {
		srv, cfg, readyDir, events := newTestEnvoyServer(t, "signal-driven")
		srv.onConfigChange(t.Context(), cfg)

		var oldPIDs []int
		var oldExited []<-chan struct{}

		pid, exited := currentSubprocess(t, srv)
		waitForHelperReady(t, readyDir, pid)

		levels := []config.LogLevel{
			config.LogLevelDebug,
			config.LogLevelWarn,
			config.LogLevelInfo,
			config.LogLevelError,
			config.LogLevelDebug,
		}
		for _, lvl := range levels {
			oldPIDs = append(oldPIDs, pid)
			oldExited = append(oldExited, exited)

			nextCfg := cfg.Clone()
			nextCfg.Options.LogLevel = lvl
			srv.onConfigChange(t.Context(), nextCfg)

			pid, exited = currentSubprocess(t, srv)
			waitForHelperReady(t, readyDir, pid)
		}

		t.Cleanup(func() {
			for _, p := range oldPIDs {
				_ = syscall.Kill(p, syscall.SIGKILL)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		})

		for i, oldPID := range oldPIDs {
			if runtime.GOOS == "linux" {
				_ = syscall.Kill(oldPID, syscall.SIGKILL)
			}
			waitForChannelClosed(t, oldExited[i], "superseded subprocess did not exit")
		}

		assertNoUnexpectedExit(t, events, 100*time.Millisecond)

		triggeredAt := time.Now()
		require.NoError(t, syscall.Kill(pid, syscall.SIGUSR2))

		select {
		case ev := <-events:
			assert.Equal(t, pid, ev.pid)
			assert.Less(t, ev.at.Sub(triggeredAt), 500*time.Millisecond)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for latest subprocess unexpected exit")
		}
		waitForChannelClosed(t, exited, "latest subprocess did not exit")
		assertNoUnexpectedExit(t, events, 50*time.Millisecond)
	})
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
