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
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

func newConfigServer(t *testing.T, change ...func(*config.Options)) (databroker.Server, *config.Options) {
	t.Helper()
	opts := config.NewDefaultOptions()
	opts.DataBroker.StorageType = config.StorageInMemoryName
	opts.SharedKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
	opts.RuntimeFlags[config.RuntimeFlagPolicyCEL] = true
	for _, f := range change {
		f(opts)
	}
	srv := databroker.NewBackendServer(noop.NewTracerProvider())
	t.Cleanup(srv.Stop)
	srv.OnConfigChange(t.Context(), config.New(opts))
	return srv, opts
}

func compareWithOPA(o *config.Options) { o.RuntimeFlags[config.RuntimeFlagPolicyCompareWithOPA] = true }

func TestConfigServiceDataSources(t *testing.T) {
	t.Parallel()

	srv, _ := newConfigServer(t, func(o *config.Options) {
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
	srv, _ := newConfigServer(t, func(o *config.Options) {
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

	srv, _ := newConfigServer(t, func(o *config.Options) {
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

func TestConfigServiceWhileComparing(t *testing.T) {
	t.Parallel()

	srv, _ := newConfigServer(t, compareWithOPA)

	_, policyErr := srv.CreatePolicy(t.Context(), connect.NewRequest(&configpb.CreatePolicyRequest{
		Policy: &configpb.Policy{
			Name:      new("bad-yaml"),
			SourcePpl: new("deny: ! device.approved"),
		},
	}))
	assert.Error(t, policyErr)

	_, routeErr := srv.CreateRoute(t.Context(), connect.NewRequest(&configpb.CreateRouteRequest{
		Route: &configpb.Route{
			Name: new("bad-inline-yaml"),
			From: "https://bad-yaml.example.com",
			To:   []string{"https://upstream.example.com"},
			Policies: []*configpb.Policy{{
				Id:        new("inline-bad"),
				SourcePpl: new("deny: ! device.approved"),
			}},
		},
	}))
	assert.Error(t, routeErr)

	_, err := srv.CreateRoute(t.Context(), connect.NewRequest(&configpb.CreateRouteRequest{
		Route: &configpb.Route{
			Name: new("custom"),
			From: "https://custom.example.com",
			To:   []string{"https://upstream.example.com"},
			Policies: []*configpb.Policy{{
				Id:   new("inline-custom"),
				Rego: []string{"package pomerium.policy\nallow := true"},
			}},
		},
	}))
	assert.NoError(t, err, "OPA still runs custom Rego")

	custom := []string{"package pomerium.policy\nallow := true"}
	for source, ok := range map[string]bool{"allow: user.authenticated": false, "allow: {and: [{accept: true}]}": true, "": true} {
		_, err = srv.CreatePolicy(t.Context(), connect.NewRequest(&configpb.CreatePolicyRequest{
			Policy: &configpb.Policy{Name: new("custom"), SourcePpl: new(source), Rego: custom},
		}))
		assert.Equal(t, ok, err == nil, "%q: %v", source, err)
	}

	// a script that Core cannot generate itself may not match the source
	script := "package pomerium.policy\n\nimport rego.v1\n\ndefault allow := [false, set()]\n\ndefault deny := [false, set()]\n\nallow := [true, set()]\n"
	res, err := srv.CreatePolicy(t.Context(), connect.NewRequest(&configpb.CreatePolicyRequest{
		Policy: &configpb.Policy{Name: new("day"), SourcePpl: new("allow: {and: [{day_of_week: mon}]}"), Rego: []string{script}},
	}))
	require.NoError(t, err)
	assert.Empty(t, res.Msg.GetPolicy().GetRego())
}

// OPA cannot decide for a route with CEL, so it must not also have custom Rego.
func TestConfigServiceRouteMixesCELAndCustomRego(t *testing.T) {
	t.Parallel()

	srv, _ := newConfigServer(t, compareWithOPA)

	const ppl, cel = "allow: {and: [{accept: true}]}", "allow: user.authenticated"
	for id, p := range map[string]*configpb.Policy{
		"ppl":    {SourcePpl: new(ppl)},
		"cel":    {SourcePpl: new(cel)},
		"custom": {Rego: []string{"package pomerium.policy\nallow := true"}},
	} {
		p.Id, p.Name = new(id), new(id)
		_, err := srv.CreatePolicy(t.Context(), connect.NewRequest(&configpb.CreatePolicyRequest{Policy: p}))
		require.NoError(t, err)
	}
	create := func(id, tunnel string, policies ...string) error {
		r := &configpb.Route{Id: new(id), Name: new(id), From: "https://" + id + ".example.com", To: []string{"https://b.example.com"}, PolicyIds: policies}
		if tunnel != "" {
			r.UpstreamTunnel = &configpb.UpstreamTunnel{SshPolicyId: new(tunnel)}
		}
		_, err := srv.CreateRoute(t.Context(), connect.NewRequest(&configpb.CreateRouteRequest{Route: r}))
		return err
	}
	update := func(source string) error {
		_, err := srv.UpdatePolicy(t.Context(), connect.NewRequest(&configpb.UpdatePolicyRequest{
			Policy: &configpb.Policy{Id: new("ppl"), Name: new("ppl"), SourcePpl: new(source)},
		}))
		return err
	}
	assert.ErrorIs(t, create("a", "", "cel", "custom"), config.ErrCustomRego)
	assert.ErrorIs(t, create("b", "cel", "custom"), config.ErrCustomRego)
	assert.NoError(t, create("empty", "", "ppl", ""))
	assert.NoError(t, update(cel), "no route mixes them")
	assert.NoError(t, update(ppl))
	assert.NoError(t, create("d", "", "ppl", "custom"))
	assert.NoError(t, create("e", "", "", "ppl"), "an empty policy ID")
	assert.ErrorIs(t, update(cel), config.ErrCustomRego, "route d has custom Rego")
}

// Two policies can each be valid, and not on the same route.
func TestConfigServiceOneLanguagePerRoute(t *testing.T) {
	t.Parallel()

	const ppl, cel, conflict = "allow: {and: [{accept: true}]}", "allow: user.authenticated", "a route uses PPL or CEL, not both"
	for _, comparing := range []bool{true, false} {
		srv, _ := newConfigServer(t, func(o *config.Options) { o.RuntimeFlags[config.RuntimeFlagPolicyCompareWithOPA] = comparing })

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
}

func TestCELNeedsPermission(t *testing.T) {
	t.Parallel()

	srv, opts := newConfigServer(t)

	const cel, ppl = "allow: user.authenticated", "allow: {or: [{authenticated_user: true}]}"
	savePolicy := func(source string) error {
		_, err := srv.CreatePolicy(t.Context(), connect.NewRequest(&configpb.CreatePolicyRequest{Policy: &configpb.Policy{Id: new("p"), Name: new("p"), SourcePpl: &source}}))
		return err
	}
	saveRoute := func(change func(*configpb.Route)) error {
		r := &configpb.Route{Id: new("r"), Name: new("r"), From: "https://a.example.com", To: []string{"https://b.example.com"}}
		change(r)
		_, err := srv.CreateRoute(t.Context(), connect.NewRequest(&configpb.CreateRouteRequest{Route: r}))
		return err
	}
	inline := func(source string) func(*configpb.Route) {
		return func(r *configpb.Route) { r.Policies = []*configpb.Policy{{SourcePpl: &source}} }
	}
	shared := func(r *configpb.Route) { r.PolicyIds = []string{"p"} }
	set := func(allowed bool) {
		opts.RuntimeFlags[config.RuntimeFlagPolicyCEL] = allowed
		srv.OnConfigChange(t.Context(), config.New(opts))
	}

	set(false)
	assert.ErrorContains(t, savePolicy(cel), "upgrade every proxy")
	assert.ErrorContains(t, saveRoute(inline(cel)), "upgrade every proxy")
	assert.NoError(t, saveRoute(inline(ppl)))
	set(true)
	assert.NoError(t, savePolicy(cel))
	set(false)
	assert.ErrorContains(t, saveRoute(shared), "upgrade every proxy", "a route must not start to use a stored policy")
	set(true)
	assert.NoError(t, saveRoute(func(r *configpb.Route) { r.Id, r.PolicyIds = new("r2"), []string{"p"} }))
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

// Core has no script for day_of_week. An older proxy runs the one that is stored.
func TestUpdateKeepsScripts(t *testing.T) {
	t.Parallel()

	const source = `allow: {and: [{day_of_week: "*"}]}`
	const script = "package pomerium.policy\nimport rego.v1\ndefault allow := [false, set()]\ndefault deny := [false, set()]\nallow := [true, {\"day-of-week-ok\"}]\n"
	const custom = "package pomerium.policy\nallow := true\n"
	require.True(t, config.IsGeneratedRego(script))
	srv, _ := newConfigServer(t, compareWithOPA)

	put := func(id string, msg proto.Message) {
		_, err := srv.Put(t.Context(), &databrokerpb.PutRequest{Records: []*databrokerpb.Record{{
			Type: grpcutil.GetTypeURL(msg), Id: id, Data: protoutil.NewAny(msg),
		}}})
		require.NoError(t, err)
	}
	get := func(id string, msg proto.Message) {
		res, err := srv.Get(t.Context(), &databrokerpb.GetRequest{Type: grpcutil.GetTypeURL(msg), Id: id})
		require.NoError(t, err)
		require.NoError(t, res.GetRecord().GetData().UnmarshalTo(msg))
	}
	put("p", &configpb.Policy{Id: new("p"), Name: new("hours"), SourcePpl: new(source), Rego: []string{script}})
	put("custom", &configpb.Policy{Id: new("custom"), Name: new("custom"), Rego: []string{custom}})
	put("r", &configpb.Route{
		Id: new("r"), Name: new("r"), From: "https://a.example.com", To: []string{"https://b.example.com"},
		PolicyIds: []string{"p", "custom"},
		Policies:  []*configpb.Policy{{SourcePpl: new(source), Rego: []string{script}}, {Rego: []string{script}}},
		UpstreamTunnel: &configpb.UpstreamTunnel{
			SshPolicy: &configpb.PPLPolicy{Raw: []byte(source)}, SshPolicyRego: []string{script},
		},
	})

	for _, mask := range []*fieldmaskpb.FieldMask{{Paths: []string{"name"}}, nil} {
		res, err := srv.UpdatePolicy(t.Context(), connect.NewRequest(&configpb.UpdatePolicyRequest{
			Policy: &configpb.Policy{Id: new("p"), Name: new("renamed"), SourcePpl: new(source)}, UpdateMask: mask,
		}))
		require.NoError(t, err)
		assert.Empty(t, res.Msg.GetPolicy().GetRego(), "clients do not see it")
		var stored configpb.Policy
		get("p", &stored)
		assert.Equal(t, []string{script}, stored.GetRego())
	}

	_, err := srv.UpdateRoute(t.Context(), connect.NewRequest(&configpb.UpdateRouteRequest{
		Route: &configpb.Route{Id: new("r"), Description: new("new")}, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description"}},
	}))
	require.NoError(t, err, "OPA still runs the custom Rego")
	_, err = srv.UpdatePolicy(t.Context(), connect.NewRequest(&configpb.UpdatePolicyRequest{
		Policy: &configpb.Policy{Id: new("p"), SourcePpl: new("allow: user.authenticated")}, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"source_ppl"}},
	}))
	require.ErrorContains(t, err, "route r (r)", "CEL beside PPL and custom Rego")
	put("both", &configpb.Policy{Id: new("both"), SourcePpl: new(source), Rego: []string{script, custom}})
	_, err = srv.UpdatePolicy(t.Context(), connect.NewRequest(&configpb.UpdatePolicyRequest{
		Policy: &configpb.Policy{Id: new("both"), Name: new("renamed")}, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"name"}},
	}))
	require.NoError(t, err)
	var both configpb.Policy
	get("both", &both)
	assert.ElementsMatch(t, []string{script, custom}, both.GetRego())
	var route configpb.Route
	get("r", &route)
	assert.Equal(t, []string{script}, route.GetPolicies()[0].GetRego())
	assert.Equal(t, []string{script}, route.GetPolicies()[1].GetRego(), "without a source it is not ours to add")
	assert.Equal(t, []string{script}, route.GetUpstreamTunnel().GetSshPolicyRego())

	change := connect.NewRequest(&configpb.UpdatePolicyRequest{
		Policy: &configpb.Policy{Id: new("p"), SourcePpl: new(`deny: {and: [{day_of_week: "*"}]}`)}, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"source_ppl"}},
	})
	_, err = srv.UpdatePolicy(t.Context(), change)
	require.ErrorIs(t, err, config.ErrCustomRego, "there is no script for the new source, so OPA cannot run the route")
	route.PolicyIds = []string{"p"}
	route.Policies = route.Policies[:1]
	put("r", &route)
	_, err = srv.UpdatePolicy(t.Context(), change)
	require.NoError(t, err)
	var stored configpb.Policy
	get("p", &stored)
	assert.Equal(t, []string{policy.DenyScript}, stored.GetRego(), "the old script is for the old source")
}

func TestUpdateRouteWithTunnelInCEL(t *testing.T) {
	t.Parallel()

	srv, _ := newConfigServer(t)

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
