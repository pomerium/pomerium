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
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/signal"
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

	srv := NewBackendServer(noop.NewTracerProvider())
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
	NewConfigSource(ctx, noop.NewTracerProvider(), baseSource, EnableConfigValidation(true),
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
	src := NewConfigSource(t.Context(), noop.NewTracerProvider(), baseSource, EnableConfigValidation(false))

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

func TestVersionedConfigStopsApplying(t *testing.T) {
	ctx := t.Context()
	src := NewConfigSource(ctx, noop.NewTracerProvider(), config.NewStaticSource(config.New(config.NewDefaultOptions())), true)
	h := &versionedConfigSyncerHandler{src: src}
	update := func(feature string) {
		h.UpdateRecords(ctx, 1, []*databrokerpb.Record{{Id: "app", Data: protoutil.NewAny(&configpb.VersionedConfig{
			Conditions: []*configpb.VersionedConfig_Condition{{Feature: &feature, AtLeast: new("0.0.1")}},
			Config: &configpb.Config{Routes: []*configpb.Route{{
				From: "https://app.example.com", To: []string{"https://a.example.com"}, AllowPublicUnauthenticatedAccess: true,
			}}},
		})}})
	}
	update("config")
	require.Len(t, src.GetConfig().Options.AdditionalPolicies, 1)
	update("not-in-this-version")
	require.Empty(t, src.GetConfig().Options.AdditionalPolicies)
}

func TestInvalidPolicyKeepsLastConfig(t *testing.T) {
	ctx := t.Context()
	src := NewConfigSource(ctx, noop.NewTracerProvider(), config.NewStaticSource(config.New(config.NewDefaultOptions())), true)
	h := &versionedConfigSyncerHandler{src: src}
	update := func(to, source string, rego ...string) {
		h.UpdateRecords(ctx, 1, []*databrokerpb.Record{{Id: "app", Data: protoutil.NewAny(&configpb.VersionedConfig{Config: &configpb.Config{Routes: []*configpb.Route{{
			From: "https://app.example.com", To: []string{to}, Policies: []*configpb.Policy{{Id: new("p"), SourcePpl: &source, Rego: rego}},
		}}}})}})
	}
	update("https://a.example.com", "allow: user.authenticated")
	accepted := src.GetConfig()
	require.Len(t, accepted.Options.AdditionalPolicies, 1)
	update("https://b.example.com", "allow: user.emial == ''")
	require.Same(t, accepted, src.GetConfig())
	update("https://b.example.com", "[{allow: user.authenticated}, {deny: {and: [{reject: true}]}}]")
	require.Same(t, accepted, src.GetConfig(), "two languages")
	update("https://b.example.com", "allow: user.authenticated", "package pomerium.policy\nallow := true")
	require.Same(t, accepted, src.GetConfig())
	update("https://b.example.com", "allow: user.authenticated")
	require.NotSame(t, accepted, src.GetConfig())
}
