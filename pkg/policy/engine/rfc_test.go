package engine

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
)

// The policy examples in the CEL RFC, and others like them.
func TestRFCExamples(t *testing.T) {
	w := testWorld(t)
	w = w.with("example.com/trust", "u", object(t, map[string]any{"score": 7}))
	unapproved := w.with(recordTypeEnrollment, "e", &device.Enrollment{Id: "e"})
	onTor := w.with("example.com/tor", "10.1.2.3", object(t, map[string]any{"exit": true}))
	const office, away = "10.1.2.3", "203.0.113.9"
	web := func(session, method, path, ip string) Request {
		return Request{SessionID: session, HTTP: HTTP{Method: method, Path: path, IP: ip}}
	}
	call := func(tool, db string) Request {
		r := web("s", "POST", "/", office)
		r.MCP = MCP{Method: "tools/call", ToolCall: true, Tool: tool, Arguments: map[string]any{"database": db}}
		return r
	}
	shell := func(session, name string, approved bool) Request {
		r := web(session, "", "", office)
		r.SSH = SSH{Username: name, AccessRequestApproved: approved}
		return r
	}
	type check struct {
		world world
		req   Request
		want  string
	}
	examples := map[string][]check{
		`policy:
  allow: user.domain == "example.com" && device.approved
`: {{w, web("s", "GET", "/", office), "allow"}, {unapproved, web("s", "GET", "/", office), "deny"}, {w, web("bare", "GET", "/", office), "register device"}, {w, web("", "GET", "/", office), "sign in"}},
		`policy:
  - allow: user.domain == "example.com"
  - allow: |
      "release" in user.groups.ids &&
      http.method == "POST" &&
      http.path == "/deploy"
  - deny: has(data.tor)
`: {
			{w, web("s", "GET", "/", office), "allow"},
			{onTor, web("s", "GET", "/", office), "deny"},
			{onTor, web("", "GET", "/", office), "deny"},
			{w.with(recordTypeUser, "u", &user.User{Id: "u", Email: "a@other.com"}), web("s", "POST", "/deploy", office), "allow"},
			{w.with(recordTypeUser, "u", &user.User{Id: "u", Email: "a@other.com"}), web("s", "POST", "/", office), "deny"},
		},
		`- deny: |
    mcp.method == "tools/call" &&
    !(mcp.tool == "query_db" && mcp.arguments.database == "analytics")
- deny: has(data.tor)
- allow: user.domain == "example.com"
`: {
			{w, web("s", "GET", "/", office), "allow"},
			{w, call("query_db", "analytics"), "allow"},
			{w, call("query_db", "payroll"), "deny"},
			{w, call("drop", "analytics"), "deny"},
			{onTor, call("query_db", "analytics"), "deny"},
			{w, web("", "GET", "/", office), "sign in"},
		},
		`allow: |
  "engineering" in user.groups.ids &&
  device.approved &&
  source.ip.inCIDR("10.0.0.0/8")
`: {{w, web("s", "GET", "/", office), "allow"}, {w, web("s", "GET", "/", away), "deny"}, {w, web("", "GET", "/", away), "deny"}, {w, web("", "GET", "/", office), "sign in"}},
		`- allow: '"engineering" in user.groups.ids'
- allow: user.email == "auditor@example.com"
- deny: "!device.approved"
`: {{w, web("s", "GET", "/", office), "allow"}, {unapproved, web("s", "GET", "/", office), "deny"}},
		`- deny: |
    mcp.method == "tools/call" &&
    !(mcp.tool == "query_db" && mcp.arguments.database == "analytics")
- allow: ssh.username in user.claim("allowed_usernames") && ssh.access_approved
- allow: |
    "oncall" in user.groups.ids ||
    (now.getDayOfWeek("America/New_York") in [1, 2, 3, 4, 5] &&
     now.getHours("America/New_York") >= 9 &&
     now.getHours("America/New_York") < 17)
`: {{w, web("s", "GET", "/", office), "allow"}, {w, call("query_db", "analytics"), "allow"}, {w, call("query_db", "payroll"), "deny"}, {w, call("drop", "analytics"), "deny"}},
		`allow: |
  has(data.hr) && data.hr.department == "Engineering" &&
  has(data.geo) && data.geo.country == "US" &&
  has(data.trust) && data.trust.score >= 5
`: {{w, web("s", "GET", "/", office), "allow"}, {w, web("s", "GET", "/", away), "deny"}, {w.without("example.com/hr", "u"), web("s", "GET", "/", office), "deny"}, {w.with("example.com/hr", "u", nil), web("s", "GET", "/", office), "unavailable"}},
		`allow: |
  has(data.fleet) &&
  data.fleet.failing_policies == 0 &&
  now - data.fleet.last_seen <= duration("24h")
`: {
			{w, web("s", "GET", "/", office), "allow"},
			{w.with("example.com/fleet", "u", object(t, map[string]any{"last_seen": "2026-12-01T00:00:00Z", "failing_policies": 0})), web("s", "GET", "/", office), "deny"},
			{w.with("example.com/fleet", "u", object(t, map[string]any{"last_seen": "yesterday", "failing_policies": 0})), web("s", "GET", "/", office), "error"},
		},
		`allow: '"00g1a2b3" in user.groups.ids || "Engineering" in user.groups.names'
`: {
			{w.with(directory.GroupRecordType, "engineering", object(t, map[string]any{"name": "Engineering"})).with(directory.GroupRecordType, "release", object(t, map[string]any{"name": "Release"})), web("s", "GET", "/", office), "allow"},
			{w.with(directory.UserRecordType, "u", object(t, map[string]any{"group_ids": []any{"00g1a2b3"}})), web("s", "GET", "/", office), "allow"},
			{w, web("", "GET", "/", office), "sign in"},
		},
		`allow: source.ip.inCIDR("10.0.0.0/8") || user.authenticated
`: {{w, web("", "GET", "/", office), "allow"}, {w, web("", "GET", "/", away), "sign in"}, {w, web("s", "GET", "/", away), "allow"}},

		// single rules used in the text
		`allow: ssh.username in user.claim("allowed_usernames") && ssh.access_approved`: {
			{w, shell("s", "deploy", true), "allow"}, {w, shell("s", "deploy", false), "ask for approval"}, {w, shell("s", "root", false), "deny"}, {w, shell("", "deploy", false), "sign in"},
		},
		`{allow: "user.authenticated", deny: "now.getDayOfWeek() in [0, 6]"}`: {{w, web("s", "GET", "/", office), "allow"}},
		`allow: data.trust.score >= 5`:                                        {{w.with("example.com/trust", "u", object(t, map[string]any{"other": 1})), web("s", "GET", "/", office), "error"}},
	}
	for policy, checks := range examples {
		source := policy
		if rest, ok := strings.CutPrefix(policy, "policy:\n"); ok {
			source = rest
		}
		for _, c := range checks {
			assert.Equal(t, c.want, describe(evaluate(t, c.world, c.req, source)), "%s\n%+v", policy, c.req)
		}
	}

	path := os.Getenv("CEL_RFC")
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	blocks := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllSubmatch(raw, -1)
	require.NotEmpty(t, blocks)
	for _, b := range blocks {
		if strings.HasPrefix(string(b[1]), "data_sources:") {
			continue
		}
		assert.Contains(t, examples, string(b[1]), "an example in the RFC is not tested")
	}
	for _, b := range regexp.MustCompile("(?s)```text\n(.*?)```").FindAllSubmatch(raw, -1) {
		test, err := os.ReadFile("explain_test.go")
		require.NoError(t, err)
		assert.Contains(t, string(test), strings.TrimSpace(string(b[1])), "an explanation in the RFC is not tested")
	}
}

func TestSSHKeyRefusal(t *testing.T) {
	r := Request{SessionID: "s", SSH: SSH{Username: "alice", PublicKey: []byte("x")}}
	d := evaluate(t, testWorld(t), r, `allow: ssh.public_key == "ssh-ed25519 AAAA" && user.authenticated`)
	assert.True(t, d.Allow.Reasons.Has(criteria.ReasonSSHPublickeyUnauthorized), "the client must try its next key")
}
