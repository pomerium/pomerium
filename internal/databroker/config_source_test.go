package databroker

import (
	"context"
	"encoding/base64"
	"net"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/signal"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

func TestConfigSource(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	ctx, clearTimeout := context.WithTimeout(ctx, 50*time.Second)
	defer clearTimeout()

	generateCert := func(name string) ([]byte, []byte) {
		cert, err := cryptutil.GenerateCertificate(nil, name)
		require.NoError(t, err)
		certPEM, keyPEM, err := cryptutil.EncodeCertificate(cert)
		require.NoError(t, err)
		return certPEM, keyPEM
	}

	li, err := net.Listen("tcp", "127.0.0.1:0")
	if !assert.NoError(t, err) {
		return
	}
	defer func() { _ = li.Close() }()
	_, outboundPort, _ := net.SplitHostPort(li.Addr().String())

	srv := NewBackendServer(telemetry.NewNoopProvider())
	t.Cleanup(srv.Stop)

	s := grpc.NewServer()
	databrokerpb.RegisterDataBrokerServiceServer(s, srv)
	go func() { _ = s.Serve(li) }()

	u, _ := url.Parse("https://to.example.com")
	base := config.NewDefaultOptions()
	base.DataBroker.ServiceURL = "http://" + li.Addr().String()
	base.InsecureServer = true
	base.GRPCInsecure = new(true)
	base.Policies = append(base.Policies, config.Policy{
		From: "https://pomerium.io", To: config.WeightedURLs{
			{URL: *u},
		}, AllowedUsers: []string{"foo@bar.com"},
	})
	certPEM, keyPEM := generateCert("*.example.com")
	base.Cert, base.Key = base64.StdEncoding.EncodeToString(certPEM), base64.StdEncoding.EncodeToString(keyPEM)

	cfg := config.New(base)
	cfg.OutboundPort = outboundPort
	baseSource := config.NewStaticSource(cfg)
	done := signal.New()
	ch := done.Bind()
	NewConfigSource(ctx, telemetry.NewNoopProvider(), baseSource, EnableConfigValidation(true),
		func(ctx context.Context, cfg *config.Config) {
			if len(cfg.Options.AdditionalPolicies) == 1 {
				done.Broadcast(ctx)
				assert.Len(t, cfg.Options.CertificateFiles, 0, "ignores overlapping certificate")
			}
		})

	route := &configpb.Route{
		From: "https://from.example.com",
		To:   []string{"https://to.example.com"},
	}
	cert := &configpb.Settings_Certificate{}
	cert.CertBytes, cert.KeyBytes = generateCert("*.example.com")
	data := protoutil.NewAny(&configpb.Config{
		Name:   "config",
		Routes: []*configpb.Route{route},
		Settings: &configpb.Settings{
			Certificates: []*configpb.Settings_Certificate{cert},
		},
	})
	_, _ = srv.Put(ctx, &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{{
			Type: data.TypeUrl,
			Id:   "1",
			Data: data,
		}},
	})

	select {
	case <-ctx.Done():
		t.Error(context.Cause(ctx))
	case <-ch:
	}

	srv.Stop()
}

func TestAllDBConfigs(t *testing.T) {
	baseSource := config.NewStaticSource(config.New(nil))
	src := NewConfigSource(t.Context(), telemetry.NewNoopProvider(), baseSource, EnableConfigValidation(false))

	insert := func(m map[string]dbConfig, cfgs ...dbConfig) {
		for _, cfg := range cfgs {
			m[cfg.Name] = cfg
		}
	}

	config1 := dbConfig{&configpb.Config{Name: "config1"}, 101}
	config2 := dbConfig{&configpb.Config{Name: "config2"}, 102}
	config3 := dbConfig{&configpb.Config{Name: "config3"}, 103}
	insert(src.dbConfigs, config1, config2, config3)

	versionedConfig1 := dbConfig{&configpb.Config{Name: "versionedConfig1"}, 104}
	versionedConfig2 := dbConfig{&configpb.Config{Name: "versionedConfig2"}, 105}
	versionedConfig3 := dbConfig{&configpb.Config{Name: "versionedConfig3"}, 106}
	insert(src.dbVersionedConfigs, versionedConfig1, versionedConfig2, versionedConfig3)

	src.standardConfigReady = true
	src.versionedConfigReady = true

	// allDBConfigsLocked() should return the union of dbConfigs and dbVersionedConfigs.
	assert.ElementsMatch(t, []*configpb.Config{
		config1.Config,
		config2.Config,
		config3.Config,
		versionedConfig1.Config,
		versionedConfig2.Config,
		versionedConfig3.Config,
	}, slices.Collect(src.allDBConfigsLocked()))

	// allSortedDBConfigsLocked() should return the sorted union of dbConfigs and dbVersionedConfigs.
	assert.Equal(t, []*configpb.Config{
		config1.Config,
		config2.Config,
		config3.Config,
		versionedConfig1.Config,
		versionedConfig2.Config,
		versionedConfig3.Config,
	}, slices.Collect(src.allSortedDBConfigsLocked()))
}

func TestConfigSourceSettingsRuntimeFlagsOverlay(t *testing.T) {
	t.Parallel()

	route := &configpb.Route{
		From: "https://app.example.com",
		To:   []string{"https://app.internal"},
	}

	options := config.NewDefaultOptions()
	options.RuntimeFlags[config.RuntimeFlagMCP] = true
	underlying := config.New(options)
	address := "127.0.0.1:2222"
	src := &ConfigSource{
		underlyingConfig: underlying,
		dbConfigs: map[string]dbConfig{
			"dashboard-settings": {
				Config: &configpb.Config{
					Settings: &configpb.Settings{SshAddress: &address},
				},
			},
			"dashboard-route": {
				Config: &configpb.Config{Routes: []*configpb.Route{route}},
			},
		},
		dbVersionedConfigs:  map[string]dbConfig{},
		standardConfigReady: true,
		enableValidation:    true,
	}

	rebuild := func(t *testing.T) *config.Config {
		t.Helper()
		computed := underlying.Clone()
		require.NoError(t, src.buildNewConfigLocked(t.Context(), computed))
		assert.Equal(t, address, computed.Options.SSHAddr)
		assert.Len(t, computed.Options.AdditionalPolicies, 1)
		return computed
	}
	assertUnderlyingUnchanged := func(t *testing.T) {
		t.Helper()
		assert.True(t, underlying.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP))
		assert.False(t, underlying.Options.IsRuntimeFlagSet(config.RuntimeFlagAllowAnySignOutRedirectURI))
		assert.Empty(t, underlying.Options.SSHAddr)
		assert.Empty(t, underlying.Options.AdditionalPolicies)
	}

	t.Run("absent", func(t *testing.T) {
		computed := rebuild(t)
		assert.True(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP))
		assertUnderlyingUnchanged(t)
	})

	t.Run("explicit override is removed", func(t *testing.T) {
		src.dbConfigs["runtime-flags"] = dbConfig{Config: &configpb.Config{
			Settings: &configpb.Settings{RuntimeFlags: map[string]bool{
				string(config.RuntimeFlagMCP): false,
			}},
		}}
		computed := rebuild(t)
		assert.False(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP))
		assertUnderlyingUnchanged(t)

		delete(src.dbConfigs, "runtime-flags")
		computed = rebuild(t)
		assert.True(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP))
		assertUnderlyingUnchanged(t)
	})

	t.Run("unrelated override is removed", func(t *testing.T) {
		src.dbConfigs["runtime-flags"] = dbConfig{Config: &configpb.Config{
			Settings: &configpb.Settings{RuntimeFlags: map[string]bool{
				string(config.RuntimeFlagAllowAnySignOutRedirectURI): true,
			}},
		}}
		computed := rebuild(t)
		assert.True(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP))
		assert.True(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagAllowAnySignOutRedirectURI))
		assertUnderlyingUnchanged(t)

		delete(src.dbConfigs, "runtime-flags")
		computed = rebuild(t)
		assert.True(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP))
		assert.False(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagAllowAnySignOutRedirectURI))
		assertUnderlyingUnchanged(t)
	})
}

func TestConfigSourceSettingsRuntimeFlagsSortedPrecedence(t *testing.T) {
	t.Parallel()

	underlying := config.New(config.NewDefaultOptions())
	src := &ConfigSource{
		underlyingConfig: underlying,
		dbConfigs: map[string]dbConfig{
			"z-later": {Config: &configpb.Config{Settings: &configpb.Settings{RuntimeFlags: map[string]bool{
				string(config.RuntimeFlagAllowAnySignOutRedirectURI): true,
				string(config.RuntimeFlagPomeriumJWTEndpoint):        true,
			}}}},
			"a-first": {Config: &configpb.Config{Settings: &configpb.Settings{RuntimeFlags: map[string]bool{
				string(config.RuntimeFlagAllowAnySignOutRedirectURI): false,
				string(config.RuntimeFlagMCP):                        true,
			}}}},
		},
		dbVersionedConfigs:  map[string]dbConfig{},
		standardConfigReady: true,
	}

	computed := underlying.Clone()
	require.NoError(t, src.buildNewConfigLocked(t.Context(), computed))
	assert.True(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP),
		"disjoint flags from earlier records must accumulate")
	assert.True(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagPomeriumJWTEndpoint),
		"disjoint flags from later records must accumulate")
	assert.True(t, computed.Options.IsRuntimeFlagSet(config.RuntimeFlagAllowAnySignOutRedirectURI),
		"the later lexically sorted settings record must win conflicts")
	assert.False(t, underlying.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP),
		"building the computed snapshot must not mutate the shared underlying map")
}
