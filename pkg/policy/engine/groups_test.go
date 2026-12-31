package engine

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

func TestGroups(t *testing.T) {
	named := testWorld(t).
		with(directory.UserRecordType, "u", object(t, map[string]any{"group_ids": []any{"00g1", "00g2"}})).
		with(directory.GroupRecordType, "00g1", object(t, map[string]any{"name": "engineering"})).
		with(directory.GroupRecordType, "00g2", object(t, map[string]any{"name": "contractors"}))
	const allowed, denied = "allow: '\"engineering\" in user.groups.names'", "- allow: user.authenticated\n- deny: '\"auditors\" in user.groups.names'"

	for name, tc := range map[string]struct {
		world           world
		allowed, denied string
	}{
		"named":       {named, "allow", "allow"},
		"no groups":   {named.with(directory.UserRecordType, "u", object(t, map[string]any{})), "deny", "allow"},
		"no record":   {named.without(directory.UserRecordType, "u"), "deny", "deny"},
		"one missing": {named.without(directory.GroupRecordType, "00g2"), "deny", "deny"},
		"one unnamed": {named.with(directory.GroupRecordType, "00g2", object(t, map[string]any{})), "deny", "deny"},
		"unreadable":  {named.with(directory.GroupRecordType, "00g2", nil), "unavailable", "unavailable"},
		"wrong type":  {named.with(directory.GroupRecordType, "00g2", new(user.User)), "unavailable", "unavailable"},
	} {
		assert.Equal(t, tc.allowed, describe(evaluate(t, tc.world, Request{SessionID: "s"}, allowed)), name)
		assert.Equal(t, tc.denied, describe(evaluate(t, tc.world, Request{SessionID: "s"}, denied)), name)
		assert.Equal(t, "sign in", describe(evaluate(t, tc.world, Request{}, allowed)), name)
	}

	t.Run("ids do not need the names", func(t *testing.T) {
		w := named.with(directory.GroupRecordType, "00g2", nil)
		assert.Equal(t, "allow", describe(evaluate(t, w, Request{SessionID: "s"}, `allow: '"00g1" in user.groups.ids'`)))
	})
	t.Run("the namespace is not a value", func(t *testing.T) {
		for _, expr := range []string{`"x" in user.groups`, `user.groups.exists(g, g == "x")`, `has(user.groups)`, `user.groups == ["x"]`, `size(user.groups) > 0`} {
			_, err := compile(t, "allow: '"+expr+"'")
			assert.ErrorContains(t, err, "use user.groups.ids (recommended) or user.groups.names", expr)
			assert.ErrorContains(t, err, "^", expr)
		}
		_, err := compile(t, `allow: '"x" in user.groups.id'`)
		assert.ErrorContains(t, err, "undefined field 'id'")
	})
	t.Run("the namespace cannot be reached another way", func(t *testing.T) {
		// the facts an expression reads are found by name
		for _, expr := range []string{
			`has(.user.groups)`, `.user.groups == .user.groups`, `"x" in (http.method == "GET" ? .user.groups : .user.groups).ids`,
			`"x" in [.user.groups][0].ids`, `"x" in (true ? user : user).groups.ids`, `"x" in dyn(user).groups.ids`, `[user].exists(u, "x" in u.groups.ids)`,
			`has((true ? .data : .data).hr)`, `"x" in [data.fleet][0].x`,
		} {
			_, err := compile(t, "allow: '"+expr+"'")
			assert.Error(t, err, expr)
		}
		p, err := compile(t, `allow: '"engineering" in .user.groups.ids && .user.email != ""'`)
		require.NoError(t, err)
		assert.Equal(t, "sign in", describe(p.Evaluate(NewFacts(t.Context(), &Request{Now: testNow}, testWorld(t).lookup))))
	})
	t.Run("referenced groups", func(t *testing.T) {
		p, err := compile(t, `allow: '"00g1" in user.groups.ids || "engineering" in user.groups.names'`)
		require.NoError(t, err)
		assert.Equal(t, []string{"00g1"}, p.(*CEL).Groups(), "a name is not an ID")
		p, err = compile(t, `allow: '"engineering" in user.groups.names'`)
		require.NoError(t, err)
		assert.Empty(t, p.(*CEL).Groups())
		assert.True(t, p.(*CEL).ReadsGroups())
	})
}

// A service account often names a user that never signed in, so nothing is known
// about that user but the ID.
func TestDenyRefusesServiceAccountWithoutUserRecord(t *testing.T) {
	w := testWorld(t).with(recordTypeServiceAccount, "sa", &user.ServiceAccount{Id: "sa", UserId: "robot"})
	req := Request{SessionID: "sa"}
	const allow = "- allow: user.id == \"robot\"\n"
	for deny, want := range map[string]string{
		``: "allow",
		`- deny: '"suspended" in user.claim("status")'`:                       "deny",
		`- deny: user.email == "evil@example.com"`:                            "deny",
		`- deny: '"contractors" in user.groups.ids'`:                          "deny",
		`- deny: 'user.id != "robot" && "suspended" in user.claim("status")'`: "allow",
	} {
		assert.Equal(t, want, describe(evaluate(t, w, req, allow+deny)), deny)
	}
}

func TestWrongArgumentType(t *testing.T) {
	req := Request{MCP: MCP{Method: "tools/call", Tool: "x", Arguments: map[string]any{"ip": 7.0, "list": []any{"10.0.0.1"}}}}
	for _, expr := range []string{`mcp.arguments.ip.inCIDR("10.0.0.0/8")`, `mcp.arguments.list.inCIDR("10.0.0.0/8")`, `mcp.arguments.none.inCIDR("10.0.0.0/8")`} {
		assert.Equal(t, "error", describe(evaluate(t, testWorld(t), req, "- allow: 'true'\n- deny: '"+expr+"'")), expr)
	}
}
