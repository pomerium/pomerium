package evaluator

import (
	"bytes"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/storage"
)

// A producer sends CEL with a script that denies, so a proxy that only runs
// Rego refuses the route instead of dropping the rule.
func TestMixedVersions(t *testing.T) {
	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	p := &config.Policy{
		AllowPublicUnauthenticatedAccess: true,
		SubPolicies:                      []config.SubPolicy{{ID: "p", SourcePPL: `allow: "true"`, Rego: []string{policy.DenyScript}}},
	}
	current, err := NewPolicyEvaluator(ctx, store.New(), p, false)
	require.NoError(t, err)
	res, err := current.Evaluate(ctx, &PolicyRequest{})
	require.NoError(t, err)
	assert.True(t, res.Allow.Value && !res.Deny.Value)

	previous, err := NewOPAPolicyEvaluator(ctx, store.New(), p, false)
	require.NoError(t, err)
	res, err = previous.Evaluate(ctx, &PolicyRequest{})
	require.NoError(t, err)
	assert.True(t, res.Deny.Value)
}

func TestCustomRego(t *testing.T) {
	const custom, source = "package pomerium.policy\nallow := true", "allow: {and: [{accept: true}]}"
	generated, err := policy.GenerateRegoFromReader(strings.NewReader(source))
	require.NoError(t, err)
	const older = "package pomerium.policy\n\ndefault allow = [false, set()]\n\ndefault deny = [false, set()]\n"
	for name, tc := range map[string]struct {
		sub    config.SubPolicy
		custom bool
	}{
		"generated only":       {config.SubPolicy{SourcePPL: source, Rego: []string{generated}}, false},
		"blank script":         {config.SubPolicy{SourcePPL: source, Rego: []string{"", generated}}, false},
		"generated long ago":   {config.SubPolicy{SourcePPL: source, Rego: []string{older}}, false},
		"custom beside source": {config.SubPolicy{SourcePPL: source, Rego: []string{custom}}, true},
		"custom with defaults": {config.SubPolicy{SourcePPL: source, Rego: []string{"package pomerium.policy\nimport rego.v1\ndefault allow := false\ndefault deny := false\ndeny if { true }\n"}}, true},
		"custom only":          {config.SubPolicy{Rego: []string{custom}}, true},
		"custom and generated": {config.SubPolicy{SourcePPL: source, Rego: []string{custom, generated}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewPolicyEvaluator(t.Context(), store.New(), &config.Policy{SubPolicies: []config.SubPolicy{tc.sub}}, false)
			assert.Equal(t, tc.custom, err != nil, "%v", err)
			if tc.custom {
				assert.ErrorIs(t, err, config.ErrCustomRego)
			}
		})
	}
}

// In the release before the engine takes over, OPA decides and the log says
// what would change.
func TestCompareRelease(t *testing.T) {
	const custom = "package pomerium.policy\nallow := input.http.method == \"GET\""
	generated, err := policy.GenerateRegoFromReader(strings.NewReader("allow: {and: [{accept: true}]}"))
	require.NoError(t, err)
	route := func(from string, sp config.SubPolicy) *config.Policy {
		return &config.Policy{From: from, To: config.WeightedURLs{{URL: *mustParseURL("https://to.example.com")}}, SubPolicies: []config.SubPolicy{sp}}
	}
	same := route("https://same.example.com", config.SubPolicy{SourcePPL: "allow: {and: [{accept: true}]}", Rego: []string{generated}})
	handwritten := route("https://custom.example.com", config.SubPolicy{Rego: []string{custom}})
	// OPA ignores a source that has no script
	differs := route("https://differs.example.com", config.SubPolicy{SourcePPL: "allow: {and: [{accept: true}]}"})
	cel := route("https://cel.example.com", config.SubPolicy{SourcePPL: `allow: http.method == "GET"`, Rego: []string{policy.DenyScript}})

	var logs bytes.Buffer
	ctx := zerolog.New(zerolog.SyncWriter(&logs)).WithContext(storage.WithQuerier(t.Context(), storage.NewStaticQuerier()))
	e, err := New(ctx, store.New(), nil, WithPolicies([]*config.Policy{same, handwritten, differs, cel}), WithCompareWithOPA(true))
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(logs.String(), "custom Rego, which a later release refuses"))
	assert.Contains(t, logs.String(), "https://custom.example.com")

	for _, tc := range []struct {
		route     *config.Policy
		allow     bool
		disagrees bool
	}{{same, true, false}, {handwritten, true, false}, {differs, false, true}, {cel, true, false}} {
		logs.Reset()
		res, err := e.Evaluate(ctx, &Request{Policy: tc.route, HTTP: RequestHTTP{Method: "GET", URL: tc.route.From}})
		require.NoError(t, err)
		assert.Equal(t, tc.allow, res.Allow.Value && !res.Deny.Value, tc.route.From)
		assert.Equal(t, tc.disagrees, strings.Contains(logs.String(), "the policy engines disagree"), "%s: %s", tc.route.From, logs.String())
	}
}

func TestSummarize(t *testing.T) {
	approval := NewRuleResult(true, criteria.ReasonSSHAccessRequestRequired)
	for want, res := range map[engine.Answer]*PolicyResponse{
		engine.AnswerApproval: {Allow: NewRuleResult(true, criteria.ReasonEmailOK), Deny: approval},
		engine.AnswerDenied:   {Allow: NewRuleResult(false, criteria.ReasonEmailUnauthorized), Deny: approval},
		engine.AnswerGrant:    {Allow: NewRuleResult(true, criteria.ReasonEmailOK), Deny: NewRuleResult(false)},
	} {
		got, _ := summarize(res, nil)
		assert.Equal(t, want, got)
	}
}
