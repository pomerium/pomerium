package evaluator

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/databroker"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/storage"
)

// Without a client CA, Envoy passes on a certificate that nobody has verified.
func TestCertificateWithoutCA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader,
		&x509.Certificate{SerialNumber: big.NewInt(1), EmailAddresses: []string{"admin@example.com"}},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	require.NoError(t, err)
	forgedLeafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	ppl, err := parser.ParseYAML(strings.NewReader(`allow: '"admin@example.com" in cert.emails'`))
	require.NoError(t, err)
	route := &config.Policy{
		From:   "https://admin.example.com",
		To:     config.WeightedURLs{{URL: *mustParseURL("https://to.example.com")}},
		Policy: &config.PPLPolicy{Policy: ppl},
	}

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	e, err := New(ctx, store.New(), nil,
		WithPolicies([]*config.Policy{route}),
		WithAddDefaultClientCertificateRule(true),
	)
	require.NoError(t, err)

	res, err := e.Evaluate(ctx, &Request{
		Policy: route,
		HTTP: RequestHTTP{
			Method: http.MethodGet,
			URL:    "https://admin.example.com/",
			ClientCertificate: ClientCertificateInfo{
				Presented: true,
				Leaf:      forgedLeafPEM,
			},
		},
	})
	require.NoError(t, err)
	assert.False(t, res.Allow.Value, "nothing verified the certificate")
}

func TestStaleScript(t *testing.T) {
	oldAllowRego, err := policy.GenerateRegoFromReader(strings.NewReader(`allow: {and: [{accept: true}]}`))
	require.NoError(t, err)

	bundle := databroker.NewConfigBundle()
	bundle.Policies["p1"] = &configpb.Policy{
		Id:        new("p1"),
		SourcePpl: new(`deny: user.authenticated`),
		Rego:      []string{oldAllowRego},
	}
	bundle.Routes["r1"] = &configpb.Route{
		Id:        new("r1"),
		From:      "https://a.example.com",
		To:        []string{"https://b.example.com"},
		PolicyIds: []string{"p1"},
	}

	snap := bundle.Snapshot("bundle")
	cfgPolicy, err := config.NewPolicyFromProto(snap.Routes[0])
	require.NoError(t, err)

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier(
		&session.Session{Id: "s1", UserId: "u1"},
	))

	// the engine reads the source
	newEval, err := NewPolicyEvaluator(ctx, store.New(), cfgPolicy, false)
	require.NoError(t, err)
	newRes, err := newEval.Evaluate(ctx, &PolicyRequest{Session: RequestSession{ID: "s1"}})
	require.NoError(t, err)
	assert.True(t, newRes.Deny.Value, "new proxy denies")

	// an older proxy runs the script
	oldEval, err := NewOPAPolicyEvaluator(ctx, store.New(), cfgPolicy, false)
	require.NoError(t, err)
	oldRes, err := oldEval.Evaluate(ctx, &PolicyRequest{Session: RequestSession{ID: "s1"}})
	require.NoError(t, err)
	assert.True(t, oldRes.Deny.Value, "old proxy denies")
}

func TestTunnelScriptForOlderProxies(t *testing.T) {
	t.Parallel()

	oldAllowRego, err := policy.GenerateRegoFromReader(strings.NewReader(`allow: {and: [{accept: true}]}`))
	require.NoError(t, err)

	bundle := databroker.NewConfigBundle()
	bundle.Routes["r1"] = &configpb.Route{
		Id:   new("r1"),
		From: "https://tunnel.example.com",
		To:   []string{"https://upstream.example.com"},
		UpstreamTunnel: &configpb.UpstreamTunnel{
			SshPolicy:     &configpb.PPLPolicy{Raw: []byte(`deny: {and: [{accept: true}]}`)},
			SshPolicyRego: []string{oldAllowRego},
		},
	}

	snap := bundle.Snapshot("bundle")
	cfgPolicy, err := config.NewPolicyFromProto(snap.Routes[0])
	require.NoError(t, err)

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	req := &PolicyRequest{SSH: RequestSSH{EvalMode: EvalModeReverseTunnel}}

	newEval, err := NewPolicyEvaluator(ctx, store.New(), cfgPolicy, false)
	require.NoError(t, err)
	newRes, err := newEval.Evaluate(ctx, req)
	require.NoError(t, err)
	assert.True(t, newRes.Deny.Value, "new proxy denies")

	oldEval, err := NewOPAPolicyEvaluator(ctx, store.New(), cfgPolicy, false)
	require.NoError(t, err)
	oldRes, err := oldEval.Evaluate(ctx, req)
	require.NoError(t, err)
	assert.True(t, oldRes.Deny.Value, "old proxy denies")
}

func TestCompareReleaseUnreadableSource(t *testing.T) {
	t.Parallel()

	oldAllowRego, err := policy.GenerateRegoFromReader(strings.NewReader(`allow: {and: [{accept: true}]}`))
	require.NoError(t, err)

	route := &config.Policy{
		From: "https://a.example.com",
		To:   config.WeightedURLs{{URL: *mustParseURL("https://to.example.com")}},
		SubPolicies: []config.SubPolicy{{
			ID:        "p1",
			SourcePPL: "deny: ! device.approved",
			Rego:      []string{oldAllowRego},
		}},
	}
	opts := config.NewDefaultOptions()
	opts.RuntimeFlags[config.RuntimeFlagPolicyCompareWithOPA] = true
	opts.AdditionalPolicies = []config.Policy{*route}

	assert.ErrorContains(t, opts.ValidatePolicies(), "quote the deny expression")

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	_, err = New(ctx, store.New(), nil, WithPolicies([]*config.Policy{route}), WithCompareWithOPA(true))
	assert.ErrorContains(t, err, "quote the deny expression")
}

// Core can evaluate criteria that only other products can generate a script for.
func TestCriteriaWithoutScript(t *testing.T) {
	t.Parallel()

	const source = `allow: {and: [{day_of_week: "*"}]}`
	theirs := "package pomerium.policy\n\nimport rego.v1\n\ndefault allow := [false, set()]\n\ndefault deny := [false, set()]\n\nallow := [true, {\"day-of-week-ok\"}]\n"
	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	allowed := func(route *config.Policy) bool {
		opts := config.NewDefaultOptions()
		opts.RuntimeFlags[config.RuntimeFlagPolicyCompareWithOPA] = true
		opts.AdditionalPolicies = []config.Policy{*route}
		require.NoError(t, opts.ValidatePolicies())
		e, err := New(ctx, store.New(), nil, WithPolicies([]*config.Policy{route}), WithCompareWithOPA(true))
		require.NoError(t, err)
		res, err := e.Evaluate(ctx, &Request{Policy: route, HTTP: RequestHTTP{Method: "GET", URL: route.From}})
		require.NoError(t, err)
		return res.Allow.Value && !res.Deny.Value
	}

	for name, tc := range map[string]struct{ source, script, want string }{
		"sent with a script":    {source, theirs, theirs},
		"sent without a script": {source, "", policy.DenyScript},
		"unknown criterion":     {`allow: {and: [{day_of_weak: "*"}]}`, theirs, policy.DenyScript},
	} {
		bundle := databroker.NewConfigBundle()
		bundle.Routes["r1"] = &configpb.Route{
			Id: new("r1"), From: "https://a.example.com", To: []string{"https://b.example.com"},
			Policies: []*configpb.Policy{{Id: new("p1"), SourcePpl: new(tc.source), Rego: []string{tc.script}}},
		}
		route := bundle.Snapshot("bundle").Routes[0]
		assert.Equal(t, []string{tc.want}, route.Policies[0].Rego, name)
		if tc.source == source {
			p, err := config.NewPolicyFromProto(route)
			require.NoError(t, err)
			assert.True(t, allowed(p), name)
		}
	}

	ppl, err := parser.ParseYAML(strings.NewReader(source))
	require.NoError(t, err)
	assert.True(t, allowed(&config.Policy{
		From: "https://file.example.com", To: config.WeightedURLs{{URL: *mustParseURL("https://b.example.com")}},
		Policy: &config.PPLPolicy{Policy: ppl},
	}), "a configuration file")
}

// Whatever scripts come with a source that denies, no proxy may grant access:
// not an older one, which runs the scripts, and not one that runs both engines.
func TestScriptsNeverWidenTheSource(t *testing.T) {
	t.Parallel()

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	stale, err := policy.GenerateRegoFromReader(strings.NewReader("allow: {and: [{accept: true}]}"))
	require.NoError(t, err)
	kinds := []string{stale, "package pomerium.policy\nallow := true\n", policy.DenyScript, " "}
	lists := [][]string{nil}
	for _, a := range kinds {
		lists = append(lists, []string{a})
		for _, b := range kinds {
			lists = append(lists, []string{a, b})
			for _, c := range kinds {
				lists = append(lists, []string{a, b, c})
			}
		}
	}

	check := func(route *configpb.Route, msg string) {
		bundle := databroker.NewConfigBundle()
		bundle.Routes["r"] = route
		p, err := config.NewPolicyFromProto(bundle.Snapshot("bundle").Routes[0])
		require.NoError(t, err, msg)

		old, err := NewOPAPolicyEvaluator(ctx, store.New(), p, false)
		require.NoError(t, err, msg)
		res, err := old.Evaluate(ctx, &PolicyRequest{HTTP: RequestHTTP{Method: "GET"}})
		require.NoError(t, err, msg)
		assert.False(t, res.Allow.Value && !res.Deny.Value, "an older proxy: %s", msg)

		opts := config.NewDefaultOptions()
		opts.RuntimeFlags[config.RuntimeFlagPolicyCompareWithOPA] = true
		opts.AdditionalPolicies = []config.Policy{*p}
		if opts.ValidatePolicies() != nil {
			return // refused
		}
		both, err := New(ctx, store.New(), nil, WithPolicies([]*config.Policy{p}), WithCompareWithOPA(true))
		require.NoError(t, err, msg)
		got, err := both.Evaluate(ctx, &Request{Policy: p, HTTP: RequestHTTP{Method: "GET", URL: p.From}})
		require.NoError(t, err, msg)
		assert.False(t, got.Allow.Value && !got.Deny.Value, "a proxy with both engines: %s", msg)
	}

	servers := map[bool]databroker.Server{}
	for _, comparing := range []bool{false, true} {
		opts := config.NewDefaultOptions()
		opts.DataBroker.StorageType = config.StorageInMemoryName
		opts.SharedKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
		opts.RuntimeFlags[config.RuntimeFlagPolicyCompareWithOPA] = comparing
		opts.RuntimeFlags[config.RuntimeFlagPolicyCEL] = true
		srv := databroker.NewBackendServer(noop.NewTracerProvider())
		t.Cleanup(srv.Stop)
		srv.OnConfigChange(ctx, config.New(opts))
		servers[comparing] = srv
	}

	saved := 0
	for _, source := range []string{
		"deny: {and: [{accept: true}]}",
		"deny: 'true'",
		"deny: {and: [{day_of_week: '*'}]}",
		"deny: {and: [{day_of_weak: '*'}]}",
		"deny: [",
	} {
		for _, scripts := range lists {
			msg := fmt.Sprintf("%s beside %q", source, scripts)
			route := func(p *configpb.Policy) *configpb.Route {
				return &configpb.Route{Id: new("r"), From: "https://a.example.com", To: []string{"https://b.example.com"}, Policies: []*configpb.Policy{p}}
			}
			p := &configpb.Policy{Name: new("p"), SourcePpl: new(source), Rego: scripts}
			// Core cannot check the one script that another product sent for a
			// criterion that only it can generate.
			if !strings.Contains(source, "day_of_week") || !slices.Contains(scripts, stale) {
				check(route(p), msg)
			}
			for comparing, srv := range servers {
				res, err := srv.CreatePolicy(ctx, connect.NewRequest(&configpb.CreatePolicyRequest{Policy: p}))
				if err == nil {
					saved++
					check(route(res.Msg.GetPolicy()), fmt.Sprintf("saved, comparing=%v: %s", comparing, msg))
				}
			}
		}
	}
	assert.Greater(t, saved, 50)
}

// snapshotOnMain resolves the policies of a route like the releases before this
// one, which read the stored records with their own code.
func snapshotOnMain(route *configpb.Route, policies ...*configpb.Policy) *configpb.Route {
	route = proto.CloneOf(route)
	for _, p := range policies {
		p = proto.CloneOf(p)
		if len(p.Rego) == 0 && p.GetSourcePpl() != "" {
			if script, err := policy.GenerateRegoFromReader(strings.NewReader(p.GetSourcePpl())); err == nil {
				p.Rego = []string{script}
			}
		}
		if route.GetUpstreamTunnel().GetSshPolicyId() == p.GetId() {
			route.UpstreamTunnel = &configpb.UpstreamTunnel{SshPolicyRego: p.Rego}
		}
		route.Policies = append(route.Policies, p)
	}
	route.PolicyIds = nil
	return route
}

// An older proxy, or a new one after a rollback, reads what the config service
// has stored. It must not grant access that the source denies.
func TestOlderProxyReadsStoredPolicies(t *testing.T) {
	t.Parallel()

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	stale, err := policy.GenerateRegoFromReader(strings.NewReader("allow: {and: [{accept: true}]}"))
	require.NoError(t, err)
	const custom = "package pomerium.policy\nallow := true\n"

	var export []string // OLD_PROXY_RECORDS has a checkout of main decide too
	check := func(msg string, route *configpb.Route, policies ...*configpb.Policy) {
		bs, err := proto.Marshal(route)
		require.NoError(t, err)
		line := [][]byte{bs}
		for _, p := range policies {
			bs, err := proto.Marshal(p)
			require.NoError(t, err)
			line = append(line, bs)
		}
		bs, err = json.Marshal(line)
		require.NoError(t, err)
		export = append(export, string(bs))

		p, err := config.NewPolicyFromProto(snapshotOnMain(route, policies...))
		require.NoError(t, err, msg)
		old, err := NewOPAPolicyEvaluator(ctx, store.New(), p, false)
		require.NoError(t, err, msg)
		for _, mode := range []RequestSSH{{}, {EvalMode: EvalModeReverseTunnel}} {
			res, err := old.Evaluate(ctx, &PolicyRequest{HTTP: RequestHTTP{Method: "GET"}, SSH: mode})
			require.NoError(t, err, msg)
			assert.False(t, res.Allow.Value && !res.Deny.Value, "tunnel=%v: %s", mode.EvalMode == EvalModeReverseTunnel, msg)
		}
	}

	for _, comparing := range []bool{false, true} {
		opts := config.NewDefaultOptions()
		opts.DataBroker.StorageType = config.StorageInMemoryName
		opts.SharedKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
		opts.RuntimeFlags[config.RuntimeFlagPolicyCompareWithOPA] = comparing
		opts.RuntimeFlags[config.RuntimeFlagPolicyCEL] = true
		srv := databroker.NewBackendServer(noop.NewTracerProvider())
		t.Cleanup(srv.Stop)
		srv.OnConfigChange(ctx, config.New(opts))
		stored := func(id string, msg proto.Message) {
			res, err := srv.Get(ctx, &databrokerpb.GetRequest{Type: grpcutil.GetTypeURL(msg), Id: id})
			require.NoError(t, err)
			require.NoError(t, res.GetRecord().GetData().UnmarshalTo(msg))
		}

		for i, deny := range []string{"{and: [{accept: true}]}", "'true'", "{and: [{day_of_week: '*'}]}"} {
			source := "[{allow: " + []string{"{and: [{accept: true}]}", "'true'", "{and: [{accept: true}]}"}[i] + "}, {deny: " + deny + "}]"
			for j, scripts := range [][]string{nil, {stale}, {policy.DenyScript}, {custom}, {stale, custom}, {""}, {" ", stale}} {
				id := fmt.Sprintf("p-%d-%d", i, j)
				msg := fmt.Sprintf("comparing=%v: %s beside %q", comparing, source, scripts)
				route := func(id string) *configpb.Route {
					return &configpb.Route{
						Id: new(id), Name: new(id), From: "https://" + id + ".example.com", To: []string{"https://b.example.com"},
						AllowPublicUnauthenticatedAccess: true,
					}
				}

				_, err := srv.CreatePolicy(ctx, connect.NewRequest(&configpb.CreatePolicyRequest{
					Policy: &configpb.Policy{Id: new(id), Name: new(id), SourcePpl: new(source), Rego: scripts},
				}))
				if err == nil {
					p := new(configpb.Policy)
					stored(id, p)
					r := route("r")
					r.UpstreamTunnel = &configpb.UpstreamTunnel{SshPolicyId: new(id)}
					check("created: "+msg, r, p)
				}

				// the source changes and the client says nothing about the script
				_, err = srv.CreatePolicy(ctx, connect.NewRequest(&configpb.CreatePolicyRequest{
					Policy: &configpb.Policy{Id: new(id + "-u"), Name: new(id), SourcePpl: new("allow: {and: [{accept: true}]}"), Rego: scripts},
				}))
				if err == nil && !slices.Contains(scripts, custom) {
					// the service is rolled back, and then only the source changes
					p := new(configpb.Policy)
					stored(id+"-u", p)
					assert.Empty(t, p.GetRego(), "ordinary PPL has no stored script that could go out of date")
					if i != 1 {
						p.SourcePpl = new("deny: {and: [{accept: true}]}")
						check("rolled back: "+msg, route("r"), p)
					}
				}
				if err == nil {
					_, err = srv.UpdatePolicy(ctx, connect.NewRequest(&configpb.UpdatePolicyRequest{
						Policy:     &configpb.Policy{Id: new(id + "-u"), SourcePpl: new(source)},
						UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"source_ppl"}},
					}))
				}
				if err == nil {
					p := new(configpb.Policy)
					stored(id+"-u", p)
					check("updated: "+msg, route("r"), p)
				}

				_, err = srv.CreateRoute(ctx, connect.NewRequest(&configpb.CreateRouteRequest{Route: &configpb.Route{
					From: "https://x.example.com", To: []string{"https://b.example.com"},
					UpstreamTunnel: &configpb.UpstreamTunnel{SshPolicySource: new(source)},
				}}))
				assert.ErrorContains(t, err, "set ssh_policy")

				r := route(id)
				r.Policies = []*configpb.Policy{{Id: new("inline"), SourcePpl: new(source), Rego: scripts}}
				r.UpstreamTunnel = &configpb.UpstreamTunnel{SshPolicy: &configpb.PPLPolicy{Raw: []byte(source)}, SshPolicyRego: scripts}
				res, err := srv.CreateRoute(ctx, connect.NewRequest(&configpb.CreateRouteRequest{Route: r}))
				if err == nil {
					r := new(configpb.Route)
					stored(id, r)
					check("in a route: "+msg, r)
					assert.Equal(t, i == 1, r.GetUpstreamTunnel().GetSshPolicy() == nil, "older proxies cannot parse CEL here")
					assert.Equal(t, source, string(res.Msg.GetRoute().GetUpstreamTunnel().GetSshPolicy().GetRaw()))
					got, err := srv.GetRoute(ctx, connect.NewRequest(&configpb.GetRouteRequest{Id: id}))
					require.NoError(t, err)
					assert.Equal(t, source, string(got.Msg.GetRoute().GetUpstreamTunnel().GetSshPolicy().GetRaw()))
					assert.NotContains(t, res.Msg.GetRoute().GetPolicies()[0].GetRego(), policy.DenyScript, "clients do not see our scripts")
				}
			}
		}

		p := new(configpb.Policy)
		stored("p-1-0", p)
		assert.Equal(t, []string{policy.DenyScript}, p.GetRego())
		got, err := srv.GetPolicy(ctx, connect.NewRequest(&configpb.GetPolicyRequest{Id: "p-1-0"}))
		require.NoError(t, err)
		assert.Empty(t, got.Msg.GetPolicy().GetRego())
	}
	assert.Greater(t, len(export), 40)
	if path := os.Getenv("OLD_PROXY_RECORDS"); path != "" {
		require.NoError(t, os.WriteFile(path, []byte(strings.Join(export, "\n")), 0o600))
	}
}

// OLD_PROXY_REWRITES names the routes of the test above after a checkout of main
// denied, or removed, their tunnel policy.
func TestOlderVersionRewritesTunnelPolicies(t *testing.T) {
	path := os.Getenv("OLD_PROXY_REWRITES")
	if path == "" {
		t.Skip("needs a checkout of main")
	}
	bs, err := os.ReadFile(path)
	require.NoError(t, err)
	var routes [][]byte
	require.NoError(t, json.Unmarshal(bs, &routes))
	require.NotEmpty(t, routes)
	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	for _, bs := range routes {
		r := new(configpb.Route)
		require.NoError(t, proto.Unmarshal(bs, r))
		tunnel := r.GetUpstreamTunnel()
		assert.NotEmpty(t, tunnel.GetSshPolicySource(), "main keeps a field it does not know")
		assert.Equal(t, string(tunnel.GetSshPolicy().GetRaw()), config.TunnelPolicySource(tunnel), "the old source must not come back")
		p, err := config.NewPolicyFromProto(r)
		require.NoError(t, err)
		e, err := NewPolicyEvaluator(ctx, store.New(), p, false)
		if tunnel.GetSshPolicy() != nil && len(r.GetPolicies()) > 0 {
			assert.ErrorContains(t, err, "PPL or CEL, not both", "main cannot see the CEL beside its PPL")
			continue
		}
		require.NoError(t, err)
		res, err := e.Evaluate(ctx, &PolicyRequest{SSH: RequestSSH{EvalMode: EvalModeReverseTunnel}})
		require.NoError(t, err)
		assert.False(t, res.Allow.Value && !res.Deny.Value, r)
	}
	t.Logf("%d rewritten policies", len(routes))
}
