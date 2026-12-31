package engine

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A route uses one language.
func TestOneLanguage(t *testing.T) {
	const ppl, cel = `allow: {and: [{accept: true}]}`, `allow: user.authenticated`
	for _, same := range [][]string{{ppl, ppl}, {cel, cel}, {cel, `[]`}, {`[]`, ppl}} {
		_, err := compile(t, same...)
		assert.NoError(t, err, same)
	}
	_, err := compile(t, ppl, cel, ppl, cel)
	assert.EqualError(t, err, "a route uses PPL or CEL, not both; PPL: policy0, policy2; CEL: policy1, policy3; "+
		"rewrite the PPL in CEL, or attach the policies to different routes")
	_, err = compile(t, "- "+ppl+"\n- "+cel)
	assert.ErrorContains(t, err, "a policy is PPL or CEL, not both")
}

func TestRequiredClientCertificate(t *testing.T) {
	p := mustCompile(t, `allow: "true"`).(*CEL)
	p.RequireClientCertificate = true
	for want, req := range map[Answer]Request{
		AnswerGrant:       {ValidClientCertificate: true},
		AnswerCertificate: {HTTP: HTTP{ClientCertificate: ClientCertificate{Presented: true}}},
	} {
		f := NewFacts(t.Context(), &req, testWorld(t).lookup)
		assert.Equal(t, want, p.Evaluate(f).Answer())
		assert.Equal(t, want == AnswerCertificate, Explain(p, f).Outcome == "refused: no valid client certificate")
	}
	assert.Contains(t, Describe(p), "no valid client certificate")
}

// An outage in a PPL condition that does not matter does not change the answer.
func TestPPLOutageThatDoesNotMatter(t *testing.T) {
	const allow = "- allow: {and: [{accept: true}]}\n- allow: {and: [{groups: x}]}"
	down := testWorld(t).with("type.googleapis.com/user.User", "u", nil)
	req := Request{SessionID: "s"}
	assert.Equal(t, "allow", describe(evaluate(t, down, req, allow)))
	assert.Equal(t, "unavailable", describe(evaluate(t, down, req, allow+"\n- deny: {and: [{claim/x: y}]}")))
	assert.Equal(t, "deny", describe(evaluate(t, down, req, allow+"\n- deny: {or: [{claim/x: y}, {accept: true}]}")), "a matching deny decides")
}

// PPL is frozen. OPA ignored these mistakes, so refusing them now would stop a
// configuration that works from loading.
func TestPPLMistakesThatOPAIgnored(t *testing.T) {
	for _, source := range []string{
		`allow: {and: [{date: {after: "2026-01-01", befor: "2026-02-01"}}]}`,
		`allow: {and: [{time_of_day: {timezone: UTC, after: "9:00", befor: "10:00"}}]}`,
		`allow: {and: [{record: {type: example.com/hr, exists: true, field: department, is: Sales}}]}`,
		`allow: {and: [{fleetdm: {failing_any_policy: false, note: x}}]}`,
		`allow: {and: [{domain: {in: [example.com, 42]}}]}`,
	} {
		assert.Equal(t, "allow", describe(evaluate(t, testWorld(t), Request{SessionID: "s"}, source)), source)
	}
}

// What nobody has set does not grant access and does not clear a deny.
func TestZeroValuesFailClosed(t *testing.T) {
	assert.Equal(t, StatusUnavailable, record{}.status)
	assert.Equal(t, StatusUnavailable, joined{}.status)
	allow, deny := decide([]verdict{{value: yes}}, []verdict{{}})
	assert.False(t, (&Decision{Allow: allow, Deny: deny}).Allowed())
	assert.Equal(t, unknown, oneOf([]outcome{{}}).value)
}

func TestCompileErrorsAreStable(t *testing.T) {
	for _, source := range []string{
		`allow: {and: [{http_path: {a: x, b: x, c: x}}]}`,
		`allow: {and: [{groups: {a: x, b: x, c: x}}]}`,
		`allow: {and: [{device: {a: x, b: x, c: x}}]}`,
		`allow: {and: [{client_certificate: {a: x, b: x, c: x}}]}`,
		`allow: {and: [{record: {type: t, field: f, a: x, b: x, c: x}}]}`,
	} {
		_, first := compile(t, source)
		require.Error(t, first)
		for range 20 {
			_, err := compile(t, source)
			require.EqualError(t, err, first.Error())
		}
	}
}
