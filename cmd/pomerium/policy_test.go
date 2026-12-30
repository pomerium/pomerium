package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

func TestCheckPolicy(t *testing.T) {
	ppl, err := parser.ParseYAML(bytes.NewBufferString(`allow: user.authenticated`))
	require.NoError(t, err)
	options := config.NewDefaultOptions()
	options.Policies = []config.Policy{
		{From: "https://good.example.com", Policy: &config.PPLPolicy{Policy: ppl}},
	}
	var out bytes.Buffer
	require.NoError(t, checkPolicy(&out, options))
	assert.Contains(t, out.String(), "route: user.authenticated")
}

func TestExplainPolicy(t *testing.T) {
	ppl, err := parser.ParseYAML(bytes.NewBufferString(`
- allow: '"eng" in user.groups.ids && device.approved'
- deny: data.hr.status == "inactive"
- deny: http.path.startsWith("/admin")
`))
	require.NoError(t, err)
	options := config.NewDefaultOptions()
	options.DataSources = []config.DataSource{{Name: "hr", RecordType: "example.com/hr", ForeignKey: "user.id"}}
	options.Policies = []config.Policy{{From: "https://app.example.com", Policy: &config.PPLPolicy{Policy: ppl}}}
	for _, tc := range []struct{ name, sample, want string }{
		{"allowed", `{"user":{"id":"1","groups":[{"id":"eng"}]},"device":{"approved":true},"data":{"hr":{"status":"active"}}}`, "allowed\n"},
		{"path", `{"user":{"id":"1","groups":[{"id":"eng"}]},"device":{"approved":true},"http":{"path":"/admin/x"},"data":{"hr":{"status":"active"}}}`, "refused by a deny rule\n"},
		{"data", `{"user":{"id":"1","groups":[{"id":"eng"}]},"device":{"approved":true},"data":{"hr":{"status":"inactive"}}}`, "refused by a deny rule\n"},
		{"signed out", `{}`, "sign-in needed\n"},
		{"no device", `{"user":{"id":"1","groups":[{"id":"eng"}]},"data":{"hr":{"status":"active"}}}`, "device registration needed\n"},
		{"no record", `{"user":{"id":"1","groups":[{"id":"eng"}]},"device":{"approved":true},"data":{"hr":null}}`, "refused: a deny rule could not be checked\n"},
		{"other group", `{"user":{"id":"1","groups":[{"id":"ops"}]},"device":{"approved":true},"data":{"hr":{"status":"active"}}}`, "refused: no allow rule matched\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, explainPolicy(t.Context(), &out, options, "https://app.example.com", strings.NewReader(tc.sample)))
			assert.True(t, strings.HasPrefix(out.String(), tc.want), out.String())
		})
	}
	for sample, want := range map[string]string{
		`{"usr":{}}`:             "unknown field",
		`{"data":{"crm":{}}}`:    "data.crm is not a data source",
		`{"device":{}}`:          "device needs a user",
		`{"user":{"email":"a"}}`: "user.id is required",
	} {
		assert.ErrorContains(t, explainPolicy(t.Context(), io.Discard, options, "https://app.example.com", strings.NewReader(sample)), want)
	}
	assert.ErrorContains(t, explainPolicy(t.Context(), io.Discard, options, "https://b.example.com", strings.NewReader(`{}`)), "no route from")
}

func TestExplainClientCA(t *testing.T) {
	ppl, err := parser.ParseYAML(strings.NewReader("allow: user.authenticated"))
	require.NoError(t, err)
	opts := config.NewDefaultOptions()
	opts.Policies = []config.Policy{
		{From: "https://mtls.example.com", TLSDownstreamClientCA: "ZmFrZSBDQQ==", Policy: &config.PPLPolicy{Policy: ppl}},
		{From: "https://plain.example.com", Policy: &config.PPLPolicy{Policy: ppl}},
	}
	for from, want := range map[string]string{
		"https://mtls.example.com":  "refused: no valid client certificate\n",
		"https://plain.example.com": "allowed\n",
	} {
		var out strings.Builder
		require.NoError(t, explainPolicy(t.Context(), &out, opts, from, strings.NewReader(`{"user":{"id":"1"}}`)))
		assert.True(t, strings.HasPrefix(out.String(), want), out.String())
	}
}

func TestExplainSampleData(t *testing.T) {
	explain := func(policy, sample string, sources ...config.DataSource) (string, error) {
		ppl, err := parser.ParseYAML(strings.NewReader(policy))
		require.NoError(t, err)
		opts := config.NewDefaultOptions()
		opts.DataSources = sources
		opts.Policies = []config.Policy{{From: "https://a.example.com", Policy: &config.PPLPolicy{Policy: ppl}}}
		var out bytes.Buffer
		err = explainPolicy(t.Context(), &out, opts, "https://a.example.com", strings.NewReader(sample))
		first, _, _ := strings.Cut(out.String(), "\n")
		return first, err
	}

	hr := config.DataSource{Name: "hr", RecordType: "example.com/hr", ForeignKey: "user.id"}
	for _, tc := range []struct{ policy, sample, want string }{
		{`allow: http.header("X-Tenant") == "acme"`, `{"http": {"headers": {"x-tenant": "acme"}}}`, "allowed"},
		{`allow: ssh.username == "a" && ssh.access_approved`, `{"ssh": {"username": "a", "access_approved": true}}`, "allowed"},
		{`allow: ssh.access_approved`, `{"ssh": {"username": "a"}}`, "approval needed"},
		{`{allow: user.authenticated, deny: has(data.hr)}`, `{"user":{"id":"1"},"data":{"hr":null}}`, "allowed"},
		{`{allow: user.authenticated, deny: has(data.hr)}`, `{"user":{"id":"1"},"data":{"hr":{}}}`, "refused by a deny rule"},
	} {
		got, err := explain(tc.policy, tc.sample, hr)
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, tc.sample)
	}

	got, err := explain(`allow: has(data.fleet) && data.fleet.failing_policies_count == 0`,
		`{"data":{"fleet":{"failing_policies_count":0}}}`,
		config.DataSource{Name: "fleet", Connector: "fleetdm", RecordType: "fleetdm.com/Host"})
	require.NoError(t, err)
	assert.Equal(t, "allowed", got, "a connector with a record type")

	for _, key := range []string{"request.headers.x-tenant", "request.headers.X-Org.Id", "request/headers/x-tenant"} {
		header := strings.TrimPrefix(strings.ReplaceAll(key, "/", "."), "request.headers.")
		got, err = explain(`allow: has(data.tenant)`, `{"http":{"headers":{"`+header+`":"acme"}},"data":{"tenant":{"active":true}}}`,
			config.DataSource{Name: "tenant", RecordType: "example.com/tenant", ForeignKey: key})
		require.NoError(t, err)
		assert.Equal(t, "allowed", got, key)
	}

	actor := config.DataSource{Name: "actor", RecordType: "example.com/profiles", ForeignKey: "user.id"}
	target := config.DataSource{Name: "target", RecordType: "example.com/profiles", ForeignKey: "request.headers.X-Target"}
	const policy = `allow: has(data.actor) && !has(data.target)`
	got, err = explain(policy, `{"user":{"id":"1"},"http":{"headers":{"X-Target":"2"}},"data":{"actor":{"role":"admin"}}}`, actor, target)
	require.NoError(t, err)
	assert.Equal(t, "allowed", got, "the target is another record of the same type")
	got, err = explain(policy, `{"user":{"id":"1"},"http":{"headers":{"X-Target":"1"}},"data":{"actor":{"role":"admin"}}}`, actor, target)
	require.NoError(t, err)
	assert.Equal(t, "refused: no allow rule matched", got, "the target is the same record")
	_, err = explain(policy, `{"user":{"id":"1"},"http":{"headers":{"X-Target":"1"}},"data":{"actor":{"role":"admin"},"target":{"role":"guest"}}}`, actor, target)
	assert.ErrorContains(t, err, "different record with the same ID")
}

func TestExplainRouteByPath(t *testing.T) {
	opts := config.NewDefaultOptions()
	for _, r := range [][2]string{{"/public", "allow: 'true'"}, {"/admin", "deny: 'true'"}, {"/", `allow: http.path == "/"`}} {
		ppl, err := parser.ParseYAML(strings.NewReader(r[1]))
		require.NoError(t, err)
		opts.Policies = append(opts.Policies, config.Policy{From: "https://app.example.com", Prefix: r[0], Policy: &config.PPLPolicy{Policy: ppl}})
	}
	for sample, want := range map[string]string{
		`{"http":{"path":"/public/a"}}`: "allowed\n",
		`{"http":{"path":"/admin/a"}}`:  "refused by a deny rule\n",
		`{}`:                            "allowed\n",
	} {
		var out strings.Builder
		require.NoError(t, explainPolicy(t.Context(), &out, opts, "https://app.example.com", strings.NewReader(sample)))
		assert.True(t, strings.HasPrefix(out.String(), want), out.String())
	}
	for sample, want := range map[string]string{
		`{"http":{"path":"x"}}`:                                `no route from https://app.example.com for the path "x"`,
		`{"http":{"path":"/public"},"data":{"typo":null}}`:     "data.typo is not a data source",
		`{"http":{"path":"/public"},"cert":{"pem":"not-pem"}}`: "cert.pem",
	} {
		assert.ErrorContains(t, explainPolicy(t.Context(), io.Discard, opts, "https://app.example.com", strings.NewReader(sample)), want)
	}
}

func TestCheckPolicyWithoutInlineRules(t *testing.T) {
	for source, want := range map[string]string{
		"deny: {and: [{accept: true}]}":  "Nothing can be allowed",
		"allow: {and: [{accept: true}]}": "",
	} {
		opts := config.NewDefaultOptions()
		opts.Policies = []config.Policy{{From: "https://a.example.com", SubPolicies: []config.SubPolicy{{ID: "p", Name: "shared", SourcePPL: source}}}}
		var out strings.Builder
		require.NoError(t, checkPolicy(&out, opts))
		assert.Contains(t, out.String(), want)
		assert.NotContains(t, out.String(), "route:")
		assert.NotContains(t, out.String(), "allow rules is enough")
	}
}
