package envoy

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	envoy_config_bootstrap_v3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/config/envoyconfig/filemgr"
)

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

func TestServer_writeConfig(t *testing.T) {
	t.Parallel()

	newBuilder := func(t *testing.T) *envoyconfig.Builder {
		t.Helper()
		return envoyconfig.New(
			"local-connect",
			"localhost:1111",
			"localhost:2222",
			"localhost:3333",
			"localhost:4444",
			filemgr.NewManager(filemgr.WithCacheDir(t.TempDir())),
			true,
		)
	}

	dirEntries := func(t *testing.T, dir string) []string {
		t.Helper()
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		names := make([]string, len(entries))
		for i, entry := range entries {
			names[i] = entry.Name()
		}
		return names
	}

	t.Run("fresh write and overwrite", func(t *testing.T) {
		t.Parallel()

		wd := t.TempDir()
		srv := &Server{
			wd:      wd,
			builder: newBuilder(t),
		}
		cfgPath := filepath.Join(wd, configFileName)

		cfg1 := config.New(&config.Options{
			Services:              "all",
			EnvoyAdminProfilePath: "/tmp/envoy-profile-1",
		})
		require.NoError(t, srv.writeConfig(t.Context(), cfg1, nil))

		info, err := os.Stat(cfgPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		firstBytes, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		var bootstrap1 envoy_config_bootstrap_v3.Bootstrap
		require.NoError(t, protojson.Unmarshal(firstBytes, &bootstrap1))
		assert.Equal(t, "/tmp/envoy-profile-1", bootstrap1.GetAdmin().GetProfilePath())
		assert.Equal(t, "pomerium", bootstrap1.GetNode().GetId())
		assert.Equal(t, []string{configFileName}, dirEntries(t, wd))

		cfg2 := config.New(&config.Options{
			Services:              "proxy",
			EnvoyAdminProfilePath: "/tmp/envoy-profile-2",
		})
		require.NoError(t, srv.writeConfig(t.Context(), cfg2, nil))

		info, err = os.Stat(cfgPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		secondBytes, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		assert.NotEqual(t, firstBytes, secondBytes)
		var bootstrap2 envoy_config_bootstrap_v3.Bootstrap
		require.NoError(t, protojson.Unmarshal(secondBytes, &bootstrap2))
		assert.Equal(t, "/tmp/envoy-profile-2", bootstrap2.GetAdmin().GetProfilePath())
		assert.Equal(t, "pomerium-proxy", bootstrap2.GetNode().GetId())
		assert.Equal(t, []string{configFileName}, dirEntries(t, wd))
	})

	t.Run("rename failure cleans up temp file and preserves destination", func(t *testing.T) {
		t.Parallel()

		wd := t.TempDir()
		cfgPath := filepath.Join(wd, configFileName)
		require.NoError(t, os.Mkdir(cfgPath, 0o700))
		sentinelPath := filepath.Join(cfgPath, "sentinel")
		require.NoError(t, os.WriteFile(sentinelPath, []byte("keep"), 0o600))

		srv := &Server{
			wd:      wd,
			builder: newBuilder(t),
		}
		cfg := config.New(&config.Options{
			EnvoyAdminAddress: "localhost:9901",
		})
		require.Error(t, srv.writeConfig(t.Context(), cfg, nil))

		info, err := os.Stat(cfgPath)
		require.NoError(t, err)
		assert.True(t, info.IsDir())

		sentinel, err := os.ReadFile(sentinelPath)
		require.NoError(t, err)
		assert.Equal(t, []byte("keep"), sentinel)

		assert.Equal(t, []string{configFileName}, dirEntries(t, wd))
	})
}
