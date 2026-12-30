package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

func named(t testing.TB, sources ...[2]string) Policy {
	t.Helper()
	c, err := NewCompiler(testSources()...)
	require.NoError(t, err)
	var parsed []Source
	for _, s := range sources {
		p, err := parser.ParseYAML(strings.NewReader(s[1]))
		require.NoError(t, err)
		parsed = append(parsed, Source{s[0], p})
	}
	p, err := c.Compile(parsed...)
	require.NoError(t, err)
	return p
}

func TestExplain(t *testing.T) {
	policy := named(t,
		[2]string{"route", "- allow: |\n    \"engineering\" in user.groups.ids &&\n    http.method in [\"GET\", \"HEAD\"]\n- allow: user.email == \"ceo@example.com\"\n"},
		[2]string{"company", "- deny: \"!device.approved\"\n- deny: has(data.tor)\n"},
	)
	w := testWorld(t).with(recordTypeEnrollment, "e", &device.Enrollment{Id: "e"})
	req := &Request{Now: testNow, SessionID: "s", HTTP: HTTP{Method: "GET", IP: "10.1.2.3"}}
	assert.Equal(t, `refused: the device is not approved

deny (company): unknown
  unknown  !device.approved  [nobody has approved the device yet]

deny (company): no
  no       has(data.tor)  [data.tor: no record]

allow (route): yes
  yes      "engineering" in user.groups.ids
  yes      http.method in ["GET", "HEAD"]

allow (route): no
  no       user.email == "ceo@example.com"
`, Explain(policy, NewFacts(t.Context(), req, w.lookup)).String())

	req.SessionID = ""
	assert.Equal(t, `sign-in needed

deny (company): unknown
  unknown  !device.approved  [nobody is signed in yet]

deny (company): no
  no       has(data.tor)  [data.tor: no record]

allow (route): unknown
  unknown  "engineering" in user.groups.ids  [nobody is signed in yet]
  yes      http.method in ["GET", "HEAD"]

allow (route): unknown
  unknown  user.email == "ceo@example.com"  [nobody is signed in yet]
`, Explain(policy, NewFacts(t.Context(), req, w.lookup)).String())

	assert.Equal(t, `Refused if any of these is true or cannot be checked:
  company: !device.approved
  company: has(data.tor)
Otherwise, allowed if any one of these is true:
  route: "engineering" in user.groups.ids && http.method in ["GET", "HEAD"]
  route: user.email == "ceo@example.com"
Each of the 2 allow rules is enough by itself.
`, Describe(policy))
	assert.Contains(t, Describe(mustCompile(t, "deny: has(data.tor)")), "this policy only denies")
}

// A requirement on every grant and a deny of its opposite give the same access
// whether the condition is true, false, unknown or an error.
func TestRequireIsDenyNot(t *testing.T) {
	conditions := []string{"true", "false", "user.authenticated", "data.trust.nope > 1", "has(data.fleet)"}
	for _, session := range []string{"", "s"} {
		for _, grant := range conditions {
			for _, x := range conditions {
				access := func(policy string) bool {
					return evaluate(t, testWorld(t), Request{SessionID: session}, policy).Allowed()
				}
				denied := access(fmt.Sprintf(`{allow: "%s", deny: "!(%s)"}`, grant, x))
				required := access(fmt.Sprintf(`{allow: "(%s) && (%s)"}`, grant, x))
				assert.Equal(t, required, denied, "session=%q allow %s require %s", session, grant, x)
			}
		}
	}
}

func TestRoundTrip(t *testing.T) {
	for _, in := range []string{
		"- allow: |\n    \"a\" in user.groups.ids &&\n    http.method == \"GET\"\n- deny: user.id == \"x\"\n",
		"- allow: {and: [{groups: a}]}\n- deny: {or: [{user: x}]}\n",
	} {
		p, err := parser.ParseYAML(strings.NewReader(in))
		require.NoError(t, err)
		bs, err := p.MarshalJSON()
		require.NoError(t, err)
		q, err := parser.ParseJSON(strings.NewReader(string(bs)))
		require.NoError(t, err)
		assert.Equal(t, p, q)
	}
}

func TestGroupsNamedByCEL(t *testing.T) {
	p, err := compile(t, `
- allow: '"a" in user.groups.ids && !("b" in user.groups.ids)'
- allow: '"claim" in user.claim("groups")'
- allow: 'user.groups.ids.exists(g, g.startsWith("x"))'
- allow: 'user.email in user.groups.ids'
`)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, p.(*CEL).Groups())
}
