package databroker_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/databroker"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

func newConfigServer(t *testing.T, change ...func(*config.Options)) databroker.Server {
	t.Helper()
	opts := config.NewDefaultOptions()
	opts.DataBroker.StorageType = config.StorageInMemoryName
	opts.SharedKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
	for _, f := range change {
		f(opts)
	}
	srv := databroker.NewBackendServer(noop.NewTracerProvider())
	t.Cleanup(srv.Stop)
	srv.OnConfigChange(t.Context(), config.New(opts))
	return srv
}

func TestConfigServiceDataSources(t *testing.T) {
	t.Parallel()

	srv := newConfigServer(t, func(o *config.Options) {
		o.DataSources = []config.DataSource{{Name: "hr", RecordType: "example.com/hr", ForeignKey: "user.id"}}
	})

	_, err := srv.UpdateSettings(t.Context(), connect.NewRequest(&configpb.UpdateSettingsRequest{
		Settings: &configpb.Settings{
			DataSources: []*configpb.Settings_DataSource{
				{Name: "BAD-NAME", RecordType: "example.com/x", ForeignKey: "user.typo"},
			},
		},
	}))
	assert.Error(t, err)

	// settings replace the data source of the local configuration
	_, err = srv.UpdateSettings(t.Context(), connect.NewRequest(&configpb.UpdateSettingsRequest{
		Settings: &configpb.Settings{
			DataSources: []*configpb.Settings_DataSource{
				{Name: "hr", RecordType: "example.com/hr", ForeignKey: "user.id"},
			},
		},
	}))
	require.NoError(t, err)

	_, err = srv.CreatePolicy(t.Context(), connect.NewRequest(&configpb.CreatePolicyRequest{
		Policy: &configpb.Policy{
			Name:      new("valid-policy"),
			SourcePpl: new(`allow: has(data.hr)`),
		},
	}))
	require.NoError(t, err)

	_, err = srv.UpdateSettings(t.Context(), connect.NewRequest(&configpb.UpdateSettingsRequest{
		Settings: &configpb.Settings{
			DataSources: []*configpb.Settings_DataSource{{Name: "people", RecordType: "example.com/hr", ForeignKey: "user.id"}},
		},
	}))
	assert.ErrorContains(t, err, "policy valid-policy", "a policy uses the source")

	_, err = srv.CreatePolicy(t.Context(), connect.NewRequest(&configpb.CreatePolicyRequest{
		Policy: &configpb.Policy{
			Name:      new("broken-cel-with-rego"),
			SourcePpl: new(`allow: user.emial == "a@example.com"`),
			Rego:      []string{"package pomerium.policy\nallow := true"},
		},
	}))
	assert.Error(t, err)
}

func TestConfigServiceRoutePolicies(t *testing.T) {
	srv := newConfigServer(t, func(o *config.Options) {
		o.DataSources = []config.DataSource{{Name: "hr", RecordType: "example.com/hr", ForeignKey: "user.id"}}
	})

	_, err := srv.CreateRoute(t.Context(), connect.NewRequest(&configpb.CreateRouteRequest{
		Route: &configpb.Route{
			Name: new("bad-inline"),
			From: "https://bad.example.com",
			To:   []string{"https://upstream.example.com"},
			Policies: []*configpb.Policy{{
				Id:        new("inline-bad"),
				SourcePpl: new(`allow: user.emial == "a@example.com"`),
				Rego:      []string{"package pomerium.policy\nallow := true"},
			}},
		},
	}))
	assert.Error(t, err)

	_, err = srv.CreateRoute(t.Context(), connect.NewRequest(&configpb.CreateRouteRequest{
		Route: &configpb.Route{
			Name: new("bad-tunnel"),
			From: "https://tunnel.example.com",
			To:   []string{"https://upstream.example.com"},
			UpstreamTunnel: &configpb.UpstreamTunnel{
				SshPolicy:     &configpb.PPLPolicy{Raw: []byte(`allow: has(data.hr) && user.emial == "x"`)},
				SshPolicyRego: []string{"package pomerium.policy\nallow := true"},
			},
		},
	}))
	assert.Error(t, err)

	_, err = srv.CreateRoute(t.Context(), connect.NewRequest(&configpb.CreateRouteRequest{
		Route: &configpb.Route{
			Name: new("uses-hr-tunnel"),
			From: "https://hr-tunnel.example.com",
			To:   []string{"https://upstream.example.com"},
			UpstreamTunnel: &configpb.UpstreamTunnel{
				SshPolicy: &configpb.PPLPolicy{Raw: []byte(`allow: has(data.hr)`)},
			},
		},
	}))
	require.NoError(t, err)

	_, err = srv.UpdateSettings(t.Context(), connect.NewRequest(&configpb.UpdateSettingsRequest{
		Settings: &configpb.Settings{
			DataSources: []*configpb.Settings_DataSource{
				{Name: "people", RecordType: "example.com/hr", ForeignKey: "user.id"},
			},
		},
	}))
	assert.Error(t, err)
}

func TestDataSourceOfLocalRoute(t *testing.T) {
	t.Parallel()

	ppl, err := parser.ParseYAML(strings.NewReader(`allow: has(data.hr)`))
	require.NoError(t, err)
	toURL, err := url.Parse("https://upstream.example.com")
	require.NoError(t, err)

	srv := newConfigServer(t, func(o *config.Options) {
		o.DataSources = []config.DataSource{{Name: "hr", RecordType: "example.com/hr", ForeignKey: "user.id"}}
		o.Routes = []config.Policy{{
			From:   "https://local-hr.example.com",
			To:     config.WeightedURLs{{URL: *toURL}},
			Policy: &config.PPLPolicy{Policy: ppl},
		}}
	})

	_, err = srv.UpdateSettings(t.Context(), connect.NewRequest(&configpb.UpdateSettingsRequest{
		Settings: &configpb.Settings{
			DataSources: []*configpb.Settings_DataSource{
				{Name: "people", RecordType: "example.com/hr", ForeignKey: "user.id"},
			},
		},
	}))
	assert.ErrorContains(t, err, "undefined field 'hr'")
}

// Two policies can each be valid, and not on the same route.
func TestConfigServiceOneLanguagePerRoute(t *testing.T) {
	t.Parallel()

	const ppl, cel, conflict = "allow: {and: [{accept: true}]}", "allow: user.authenticated", "a route uses PPL or CEL, not both"
	srv := newConfigServer(t)

	for id, source := range map[string]string{"old": ppl, "old2": ppl, "new": cel, "empty": "[]"} {
		_, err := srv.CreatePolicy(t.Context(), connect.NewRequest(&configpb.CreatePolicyRequest{
			Policy: &configpb.Policy{Id: new(id), Name: new(id), SourcePpl: new(source)},
		}))
		require.NoError(t, err)
	}
	create := func(id string, change func(*configpb.Route)) error {
		r := &configpb.Route{Id: new(id), Name: new(id), From: "https://" + id + ".example.com", To: []string{"https://b.example.com"}}
		change(r)
		_, err := srv.CreateRoute(t.Context(), connect.NewRequest(&configpb.CreateRouteRequest{Route: r}))
		return err
	}
	update := func(id, source string) error {
		_, err := srv.UpdatePolicy(t.Context(), connect.NewRequest(&configpb.UpdatePolicyRequest{
			Policy: &configpb.Policy{Id: new(id), Name: new(id), SourcePpl: new(source)},
		}))
		return err
	}
	inline := []*configpb.Policy{{Id: new("inline"), Name: new("inline"), SourcePpl: new(cel)}}
	for name, change := range map[string]func(*configpb.Route){
		"attached":        func(r *configpb.Route) { r.PolicyIds = []string{"new", "old"} },
		"inline":          func(r *configpb.Route) { r.PolicyIds, r.Policies = []string{"old"}, inline },
		"allowed domains": func(r *configpb.Route) { r.PolicyIds, r.AllowedDomains = []string{"new"}, []string{"example.com"} },
		"tunnel": func(r *configpb.Route) {
			r.PolicyIds, r.UpstreamTunnel = []string{"old"}, &configpb.UpstreamTunnel{SshPolicyId: new("new")}
		},
	} {
		assert.ErrorContains(t, create("a", change), conflict, name)
	}
	assert.NoError(t, create("cel", func(r *configpb.Route) { r.PolicyIds, r.Policies = []string{"new", "empty"}, inline }))
	assert.NoError(t, create("ppl", func(r *configpb.Route) { r.PolicyIds = []string{"old", "old2"} }))

	err := update("old", cel)
	assert.ErrorContains(t, err, conflict)
	assert.ErrorContains(t, err, "route ppl (ppl)", "the error names the route")
	assert.ErrorContains(t, err, "PPL: policy old2 (old2); CEL: policy old (old)", "and both policies")
	assert.ErrorContains(t, update("empty", ppl), conflict)
	assert.NoError(t, update("empty", cel))
}

// A policy can be deleted while a route refers to it. That route refuses, and the
// configuration of the others stays valid.
func TestMissingPolicyOnRouteWithCEL(t *testing.T) {
	for source, script := range map[string]bool{"allow: user.authenticated": true, "allow: {and: [{accept: true}]}": false} {
		for name, route := range map[string]*configpb.Route{
			"attached": {PolicyIds: []string{"gone", "p"}},
			"tunnel":   {PolicyIds: []string{"p"}, UpstreamTunnel: &configpb.UpstreamTunnel{SshPolicyId: new("gone")}},
			"inline":   {Policies: []*configpb.Policy{{SourcePpl: new(source)}}, PolicyIds: []string{"gone"}},
			"other":    {PolicyIds: []string{"gone"}, UpstreamTunnel: &configpb.UpstreamTunnel{SshPolicyId: new("p")}},
		} {
			bundle := databroker.NewConfigBundle()
			bundle.Policies["p"] = &configpb.Policy{Id: new("p"), SourcePpl: new(source)}
			route.Id, route.From, route.To = new("r"), "https://a.example.com", []string{"https://b.example.com"}
			bundle.Routes["r"] = route
			p, err := config.NewPolicyFromProto(bundle.Snapshot("bundle").Routes[0])
			require.NoError(t, err)
			opts := config.NewDefaultOptions()
			opts.AdditionalPolicies = []config.Policy{*p}
			assert.NoError(t, opts.ValidatePolicies(), "%s %s", name, source)
			assert.Equal(t, script, p.HasCEL())

			compiler, err := config.NewPolicyCompiler(nil)
			require.NoError(t, err)
			compiled, err := p.Compile(compiler, false)
			require.NoError(t, err)
			decide := compiled.Route
			if name == "tunnel" {
				decide = compiled.UpstreamTunnel
			}
			facts := engine.NewFacts(t.Context(), &engine.Request{}, func(context.Context, string, string) (proto.Message, error) { return nil, engine.ErrNotFound })
			assert.True(t, decide.Evaluate(facts).Deny.Value, "%s %s", name, source)
		}
	}
}

func TestUpdateRouteWithTunnelInCEL(t *testing.T) {
	t.Parallel()

	srv := newConfigServer(t)

	route := func(source string) *configpb.Route {
		return &configpb.Route{
			Id: new("r"), Name: new("r"), From: "https://a.example.com", To: []string{"https://b.example.com"},
			UpstreamTunnel: &configpb.UpstreamTunnel{SshPolicy: &configpb.PPLPolicy{Raw: []byte(source)}},
		}
	}
	const alice, bob = `allow: ssh.username == "alice"`, `allow: ssh.username == "bob"`
	_, err := srv.CreateRoute(t.Context(), connect.NewRequest(&configpb.CreateRouteRequest{Route: route(alice)}))
	require.NoError(t, err)
	for _, tc := range []struct {
		source, want string
		mask         []string
	}{
		{bob, alice, []string{"description"}},
		{bob, bob, []string{"upstream_tunnel.ssh_policy"}},
		{alice, alice, []string{"upstream_tunnel"}},
		{bob, bob, nil},
	} {
		req := &configpb.UpdateRouteRequest{Route: route(tc.source)}
		if tc.mask != nil {
			req.UpdateMask = &fieldmaskpb.FieldMask{Paths: tc.mask}
		}
		res, err := srv.UpdateRoute(t.Context(), connect.NewRequest(req))
		require.NoError(t, err, tc.mask)
		assert.Equal(t, tc.want, string(res.Msg.GetRoute().GetUpstreamTunnel().GetSshPolicy().GetRaw()), tc.mask)
	}
	r := route(alice)
	r.UpstreamTunnel.SshPolicySource = new(alice)
	_, err = srv.UpdateRoute(t.Context(), connect.NewRequest(&configpb.UpdateRouteRequest{Route: r}))
	assert.ErrorContains(t, err, "ssh_policy_source is for stored configuration")
}
