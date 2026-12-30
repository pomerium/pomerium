package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

func TestPolicyInFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	src := []byte(`
shared_secret: gXK6ggrlIW2HyKyUF9rUO4azrDgxhDPWqw9y+lJU7B8=
cookie_secret: 15WXae6fvK9Hal0RGZ600JlCaflYHtNy9bAyOLTlvmc=
data_sources:
  - name: hr
    record_type: example.com/hr
    foreign_key: user.id
    schema:
      jobTitle: string
routes:
  - from: https://app.example.com
    to: http://upstream.example.com
    policy:
      - allow: has(data.hr) && data.hr.jobTitle == "Engineer"
`)
	err := os.WriteFile(cfgPath, src, 0o600)
	require.NoError(t, err)

	opts, err := newOptionsFromConfig(cfgPath)
	require.NoError(t, err)
	require.Len(t, opts.DataSources, 1)

	compiler, err := NewPolicyCompiler(opts.DataSources)
	require.NoError(t, err)
	require.Len(t, opts.Routes, 1)
	_, compileErr := opts.Routes[0].Compile(compiler, false)
	assert.NoError(t, compileErr)
	assert.Equal(t, map[string]string{"jobTitle": "string"}, opts.DataSources[0].Schema)

	for _, bad := range []string{"deny: ! device.approved", "allow: user.emial == ''"} {
		require.NoError(t, os.WriteFile(cfgPath, []byte(strings.ReplaceAll(string(src), "allow: has(data.hr) && data.hr.jobTitle == \"Engineer\"", bad)), 0o600))
		_, err = newOptionsFromConfig(cfgPath)
		assert.Error(t, err, bad)
	}
}

func TestValidatePolicies(t *testing.T) {
	opts := NewDefaultOptions()
	opts.AdditionalPolicies = []Policy{{From: "https://a.example.com", SubPolicies: []SubPolicy{{Rego: []string{"package pomerium.policy\nallow := true"}}}}}
	assert.ErrorIs(t, opts.ValidatePolicies(), ErrCustomRego)

	opts.RuntimeFlags[RuntimeFlagPolicyCompareWithOPA] = true
	assert.NoError(t, opts.ValidatePolicies(), "OPA still runs it")

	opts.AdditionalPolicies = []Policy{{From: "https://a.example.com", SubPolicies: []SubPolicy{{SourcePPL: `allow: user.emial == ""`}}}}
	assert.Error(t, opts.ValidatePolicies(), "OPA cannot run CEL")
}

// main keeps a field it does not know when it changes the others.
func TestTunnelPolicyChangedByOlderVersion(t *testing.T) {
	const cel, ppl = `allow: "true"`, "deny: {and: [{accept: true}]}"
	stored := func() *configpb.UpstreamTunnel {
		tunnel, err := UpstreamTunnelToProto(&UpstreamTunnel{SSHPolicy: &PPLPolicy{Source: cel}})
		require.NoError(t, err)
		assert.Nil(t, tunnel.SshPolicy)
		assert.Equal(t, cel, TunnelPolicySource(tunnel))
		return tunnel
	}
	raw := &configpb.PPLPolicy{Raw: []byte(ppl)}

	tunnel := stored()
	tunnel.SshPolicy = raw
	assert.Equal(t, ppl, TunnelPolicySource(tunnel), "a new source")

	tunnel = stored()
	tunnel.SshPolicy, tunnel.SshPolicyRego = raw, nil
	assert.Equal(t, ppl, TunnelPolicySource(tunnel), "a new source without a script")

	tunnel = stored()
	tunnel.SshPolicyRego = nil
	assert.Empty(t, TunnelPolicySource(tunnel), "no policy")

	tunnel = stored()
	tunnel.SshPolicyRego = []string{"package pomerium.policy\nallow := false"}
	assert.Empty(t, TunnelPolicySource(tunnel), "custom Rego")
}

func TestOneLanguagePerRoute(t *testing.T) {
	inline := func(source string) *PPLPolicy {
		p, err := parser.ParseYAML(strings.NewReader(source))
		require.NoError(t, err)
		return &PPLPolicy{Policy: p}
	}
	const ppl, cel = "allow: {and: [{accept: true}]}", "allow: user.authenticated"
	attached := func(name, source string) SubPolicy { return SubPolicy{ID: "id-" + name, Name: name, SourcePPL: source} }
	compiler, err := NewPolicyCompiler(nil)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		route Policy
		want  []string // what the error names
	}{
		"attached":           {Policy{SubPolicies: []SubPolicy{attached("a", ppl), attached("b", cel)}}, []string{"PPL: policy a (id-a)", "CEL: policy b (id-b)"}},
		"in the route":       {Policy{Policy: inline(ppl), SubPolicies: []SubPolicy{attached("b", cel)}}, []string{"PPL: the policy in the route", "CEL: policy b (id-b)"}},
		"allowed_domains":    {Policy{AllowedDomains: []string{"example.com"}, Policy: inline(cel)}, []string{"PPL: allowed_domains", "CEL: the policy in the route"}},
		"allowed_users":      {Policy{SubPolicies: []SubPolicy{{AllowedUsers: []string{"a"}}, attached("b", cel)}}, []string{"PPL: allowed_users"}},
		"tunnel":             {Policy{Policy: inline(ppl), UpstreamTunnel: &UpstreamTunnel{SSHPolicy: inline(cel)}}, []string{"CEL: upstream tunnel"}},
		"PPL":                {Policy{AllowedDomains: []string{"example.com"}, AllowAnyAuthenticatedUser: true, SubPolicies: []SubPolicy{attached("a", ppl)}}, nil},
		"CEL":                {Policy{AllowAnyAuthenticatedUser: true, CORSAllowPreflight: true, Policy: inline(cel), SubPolicies: []SubPolicy{attached("b", cel)}}, nil},
		"empty is neutral":   {Policy{Policy: inline("[]"), SubPolicies: []SubPolicy{attached("a", "[]"), attached("b", cel)}}, nil},
		"tunnel without own": {Policy{AllowAnyAuthenticatedUser: true, UpstreamTunnel: &UpstreamTunnel{SSHPolicy: inline(cel)}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			tc.route.From = "https://a.example.com"
			_, err := tc.route.Compile(compiler, true)
			opts := NewDefaultOptions()
			opts.AdditionalPolicies = []Policy{tc.route}
			loadErr := opts.ValidatePolicies()
			if tc.want == nil {
				assert.NoError(t, err)
				assert.NoError(t, loadErr)
				return
			}
			for _, want := range append(tc.want, "a route uses PPL or CEL, not both") {
				assert.ErrorContains(t, err, want)
				assert.ErrorContains(t, loadErr, want)
			}
			assert.ErrorContains(t, loadErr, tc.route.From)
		})
	}
}

// The settings that turn something on work the same beside PPL and beside CEL.
func TestSettingsInBothLanguages(t *testing.T) {
	compiler, err := NewPolicyCompiler(nil)
	require.NoError(t, err)
	preflight := map[string]string{"Origin": "https://b.example.com", "Access-Control-Request-Method": "GET"}
	for name, set := range map[string]func(*Policy){
		"public": func(p *Policy) { p.AllowPublicUnauthenticatedAccess = true },
		"cors":   func(p *Policy) { p.CORSAllowPreflight = true },
		"user":   func(p *Policy) { p.AllowAnyAuthenticatedUser = true },
	} {
		for _, req := range []engine.Request{
			{ValidClientCertificate: true, HTTP: engine.HTTP{Method: "GET"}},
			{ValidClientCertificate: true, HTTP: engine.HTTP{Method: "OPTIONS"}},
			{ValidClientCertificate: true, HTTP: engine.HTTP{Method: "OPTIONS", Headers: preflight}},
			{ValidClientCertificate: true, HTTP: engine.HTTP{Method: "GET", Headers: preflight}},
			{HTTP: engine.HTTP{Method: "OPTIONS", Headers: preflight}},
			{HTTP: engine.HTTP{ClientCertificate: engine.ClientCertificate{Presented: true}}},
		} {
			var answers []engine.Answer
			for _, deny := range []string{`deny: {and: [{reject: true}]}`, `deny: "false"`} {
				p := &Policy{SubPolicies: []SubPolicy{{SourcePPL: deny}}}
				set(p)
				compiled, err := p.Compile(compiler, true)
				require.NoError(t, err)
				facts := engine.NewFacts(t.Context(), &req, func(context.Context, string, string) (proto.Message, error) { return nil, engine.ErrNotFound })
				answers = append(answers, compiled.Route.Evaluate(facts).Answer())
			}
			assert.Equal(t, answers[0], answers[1], "%s: %+v", name, req)
		}
	}
}

func TestClientCertificateBesideTunnelInCEL(t *testing.T) {
	compiler, err := NewPolicyCompiler(nil)
	require.NoError(t, err)
	tunnel, err := parser.ParseYAML(strings.NewReader(`allow: ssh.username == "tunnel"`))
	require.NoError(t, err)
	for _, p := range []*Policy{
		{UpstreamTunnel: &UpstreamTunnel{SSHPolicy: &PPLPolicy{Policy: tunnel}}},
		{UpstreamTunnel: &UpstreamTunnel{SSHPolicy: &PPLPolicy{Policy: tunnel}}, AllowAnyAuthenticatedUser: true},
	} {
		compiled, err := p.Compile(compiler, true)
		require.NoError(t, err)
		facts := engine.NewFacts(t.Context(), &engine.Request{}, func(context.Context, string, string) (proto.Message, error) { return nil, engine.ErrNotFound })
		assert.Equal(t, engine.AnswerCertificate, compiled.Route.Evaluate(facts).Answer())
	}
}
