package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

var errDown = errors.New("connection refused")

// a world is what the record store knows. A nil record cannot be read.
type world map[string]proto.Message

func (w world) lookup(_ context.Context, typ, id string) (proto.Message, error) {
	msg, ok := w[typ+" "+id]
	if !ok {
		return nil, ErrNotFound
	} else if msg == nil {
		return nil, errDown
	}
	return msg, nil
}

func (w world) with(typ, id string, msg proto.Message) world {
	out := world{typ + " " + id: msg}
	for k, v := range w {
		if _, ok := out[k]; !ok {
			out[k] = v
		}
	}
	return out
}

func (w world) without(typ, id string) world {
	out := maps.Clone(w)
	delete(out, typ+" "+id)
	return out
}

func object(t testing.TB, m map[string]any) *structpb.Struct {
	s, err := structpb.NewStruct(m)
	require.NoError(t, err)
	return s
}

func claims(t testing.TB, m map[string][]any) map[string]*structpb.ListValue {
	out := map[string]*structpb.ListValue{}
	for k, v := range m {
		list, err := structpb.NewList(v)
		require.NoError(t, err)
		out[k] = list
	}
	return out
}

var testNow = time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC) // a Tuesday, 10:00 in New York

func testSources() []DataSource {
	return []DataSource{
		{Name: "hr", Schema: map[string]string{"department": "string", "level": "int"}, Resolve: ForeignKey("example.com/hr", "user.id")},
		{Name: "geo", Resolve: ForeignKey("example.com/geo", "request.ip")},
		{Name: "trust", Resolve: ForeignKey("example.com/trust", "user.id")},
		{Name: "tor", Resolve: ForeignKey("example.com/tor", "request.ip")},
		{Name: "fleet", Schema: map[string]string{"last_seen": "timestamp", "failing_policies": "int"}, Resolve: ForeignKey("example.com/fleet", "user.id")},
	}
}

func testWorld(t testing.TB) world {
	return world{
		recordTypeSession + " s": &session.Session{Id: "s", UserId: "u", Claims: claims(t, map[string][]any{
			"groups": {"admin", "staff"}, "allowed_usernames": {"alice", "deploy"},
		}), DeviceCredentials: []*session.Session_DeviceCredential{{TypeId: "any", Credential: &session.Session_DeviceCredential_Id{Id: "c"}}}},
		recordTypeSession + " bare":              &session.Session{Id: "bare", UserId: "u"},
		recordTypeUser + " u":                    &user.User{Id: "u", Email: "alice@example.com"},
		recordTypeCredential + " c":              &device.Credential{Id: "c", EnrollmentId: "e"},
		recordTypeEnrollment + " e":              &device.Enrollment{Id: "e", ApprovedBy: "admin"},
		directory.UserRecordType + " u":          object(t, map[string]any{"group_ids": []any{"engineering", "release"}}),
		"example.com/hr u":                       object(t, map[string]any{"department": "Engineering", "level": 4}),
		"example.com/geo 10.1.2.3":               object(t, map[string]any{"country": "US"}),
		"example.com/trust u":                    object(t, map[string]any{"score": 7}),
		"example.com/fleet u":                    object(t, map[string]any{"last_seen": "2026-12-29T03:00:00Z", "failing_policies": 0}),
		recordTypeDataSource + " example.com/hr": object(t, map[string]any{"foreignKey": "user.id"}),
	}
}

// compile compiles one policy for each source.
func compile(t testing.TB, sources ...string) (Policy, error) {
	t.Helper()
	c, err := NewCompiler(testSources()...)
	require.NoError(t, err)
	return compileWith(c, sources...)
}

func compileWith(c *Compiler, sources ...string) (Policy, error) {
	parsed := make([]Source, len(sources))
	for i, source := range sources {
		p, err := parser.ParseYAML(strings.NewReader(source))
		if err != nil {
			return nil, err
		}
		parsed[i] = Source{fmt.Sprint("policy", i), p}
	}
	return c.Compile(parsed...)
}

func mustCompile(t testing.TB, sources ...string) Policy {
	t.Helper()
	p, err := compile(t, sources...)
	require.NoError(t, err)
	return p
}

func evaluate(t testing.TB, w world, req Request, sources ...string) *Decision {
	t.Helper()
	p, err := compile(t, sources...)
	require.NoError(t, err)
	if req.Now.IsZero() {
		req.Now = testNow
	}
	return p.Evaluate(NewFacts(t.Context(), &req, w.lookup))
}

// describe says what the client gets.
func describe(d *Decision) string {
	reasons := d.Allow.Reasons
	if d.Deny.Value {
		reasons = d.Deny.Reasons
	}
	switch a := d.Answer(); {
	case a == AnswerSignIn, a == AnswerApproval:
		return string(a)
	case a == AnswerDevice:
		return "register device"
	case a == AnswerGrant:
		return "allow"
	case reasons.Has(criteria.ReasonDataUnavailable):
		return "unavailable"
	case reasons.Has(criteria.ReasonCELError):
		return "error"
	}
	return "deny"
}

func TestHardCases(t *testing.T) {
	healthy := testWorld(t)
	noDevice := healthy
	unapproved := healthy.with(recordTypeEnrollment, "e", &device.Enrollment{Id: "e"})
	torDown := healthy.with("example.com/tor", "10.1.2.3", nil)
	onTor := healthy.with("example.com/tor", "10.1.2.3", object(t, map[string]any{"exit": true}))
	directoryDown := healthy.with(directory.UserRecordType, "u", nil)
	noDirectory := healthy.without(directory.UserRecordType, "u")
	sessionsDown := healthy.with(recordTypeSession, "s", nil)
	const inside, outside = "10.1.2.3", "203.0.113.9"

	for _, tc := range []struct {
		name    string
		policy  string
		world   world
		session string
		ip      string
		want    string
	}{
		{"office needs no sign-in", `allow: source.ip.inCIDR("10.0.0.0/8") || user.authenticated`, healthy, "", inside, "allow"},
		{"elsewhere asks for sign-in", `allow: source.ip.inCIDR("10.0.0.0/8") || user.authenticated`, healthy, "", outside, "sign in"},
		{"elsewhere signed in", `allow: source.ip.inCIDR("10.0.0.0/8") || user.authenticated`, healthy, "s", outside, "allow"},
		{"sign-in cannot help", `allow: source.ip.inCIDR("10.0.0.0/8") && user.authenticated`, healthy, "", outside, "deny"},
		{"negated identity is not known", `allow: user.domain != "evil.com"`, healthy, "", inside, "sign in"},
		{"it depends on who the user is", `allow: "!user.authenticated"`, healthy, "", inside, "sign in"},

		{"deny on a listed address", "{allow: 'user.authenticated', deny: 'has(data.tor)'}", onTor, "s", inside, "deny"},
		{"deny on an unlisted address", "{allow: 'user.authenticated', deny: 'has(data.tor)'}", healthy, "s", inside, "allow"},
		{"deny while the list is down", "{allow: 'user.authenticated', deny: 'has(data.tor)'}", torDown, "s", inside, "unavailable"},
		{"a definite deny does not ask for sign-in", "{allow: 'user.authenticated', deny: 'has(data.tor)'}", onTor, "", inside, "deny"},
		{"allow while the list is down", "allow: user.authenticated && !has(data.tor)", torDown, "s", inside, "unavailable"},
		{"an outage that cannot matter", `allow: user.domain == "example.com" || !has(data.tor)`, torDown, "s", inside, "allow"},
		{"an outage that cannot matter, denied", `allow: user.domain == "other.com" && !has(data.tor)`, torDown, "s", inside, "deny"},

		{"an error cannot grant", `allow: data.trust.missing_field >= 5`, healthy, "s", inside, "error"},
		{"an error cannot clear a deny", "{allow: 'user.authenticated', deny: 'data.trust.missing_field < 5'}", healthy, "s", inside, "error"},
		{"negating an error is still an error", `allow: "!(data.trust.missing_field >= 5)"`, healthy, "s", inside, "error"},
		{"an error beside a sufficient grant", `allow: data.trust.missing_field >= 5 || user.domain == "example.com"`, healthy, "s", inside, "allow"},
		{"a deny on an absent record", "{allow: 'user.authenticated', deny: 'data.geo.country != \"US\"'}", healthy, "s", outside, "error"},

		{"a missing claim is empty", `allow: '"admin" in user.claim("groups")'`, healthy, "bare", inside, "deny"},
		{"a present claim", `allow: '"admin" in user.claim("groups")'`, healthy, "s", inside, "allow"},
		{"negated missing claim", `allow: '!("admin" in user.claim("groups"))'`, healthy, "bare", inside, "allow"},

		{"unregistered device", `allow: device.approved`, noDevice, "bare", inside, "register device"},
		{"device needs a user first", `allow: device.approved`, healthy, "", inside, "sign in"},
		{"approved device", `allow: device.approved`, healthy, "s", inside, "allow"},
		{"unapproved device", `allow: device.approved`, unapproved, "s", inside, "deny"},
		{"mandatory device, unregistered", "{allow: 'user.authenticated', deny: '!device.approved'}", noDevice, "bare", inside, "register device"},
		{"mandatory device, unapproved", "{allow: 'user.authenticated', deny: '!device.approved'}", unapproved, "s", inside, "deny"},

		{"groups while the directory is down", `allow: '"engineering" in user.groups.ids'`, directoryDown, "s", inside, "unavailable"},
		{"not in a group, but not in the directory", `allow: '!("contractors" in user.groups.ids)'`, noDirectory, "s", inside, "deny"},
		{"not in a group", `allow: '!("contractors" in user.groups.ids)'`, healthy, "s", inside, "allow"},
		{"claims while the directory is down", `allow: '"admin" in user.claim("groups")'`, directoryDown, "s", inside, "allow"},
		{"claims beside groups while the directory is down", `allow: '"admin" in user.claim("groups") || "x" in user.groups.ids'`, directoryDown, "s", inside, "allow"},
		{"no login loop while sessions are down", `allow: user.authenticated`, sessionsDown, "s", inside, "unavailable"},
		{"PPL: no login loop while sessions are down", `allow: {and: [{authenticated_user: true}]}`, sessionsDown, "s", inside, "unavailable"},
		{"PPL: exclusion while the directory is down", `allow: {and: [{groups: {exclude: contractors}}]}`, directoryDown, "s", inside, "unavailable"},
		{"PPL: outage that cannot matter", `allow: {or: [{source_ip: 10.0.0.0/8}, {groups: x}]}`, directoryDown, "s", inside, "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := evaluate(t, tc.world, Request{SessionID: tc.session, HTTP: HTTP{IP: tc.ip}}, tc.policy)
			assert.Equal(t, tc.want, describe(d), "allow=%v %v deny=%v %v", d.Allow.Value, d.Allow.Reasons.Strings(), d.Deny.Value, d.Deny.Reasons.Strings())
			assert.Equal(t, tc.want == "allow", d.Allowed(), "whatever the client is asked to do, access follows Allowed")
		})
	}
}

func TestDeviceNotApprovedIsReported(t *testing.T) {
	w := testWorld(t).with(recordTypeEnrollment, "e", &device.Enrollment{Id: "e"})
	d := evaluate(t, w, Request{SessionID: "s"}, `allow: user.domain == "example.com" && device.approved`)
	assert.True(t, d.Allow.Reasons.Has(criteria.ReasonDeviceUnauthorized))
	d = evaluate(t, w, Request{SessionID: "s"}, `allow: user.domain == "other.com" && device.approved`)
	assert.False(t, d.Allow.Reasons.Has(criteria.ReasonDeviceUnauthorized), "approval would not have helped")
}

func TestCompileErrors(t *testing.T) {
	for source, want := range map[string]string{
		`allow: user.emial == "a"`:                          "undefined field 'emial'",
		`allow: user.email`:                                 "must be true or false",
		`allow: user.email == 5`:                            "no matching overload",
		`allow: data.nope.x == 1`:                           "undefined field 'nope'",
		`allow: data.hr.departmnt == "x"`:                   "undefined field 'departmnt'",
		`allow: data.geo.vpn`:                               "must be true or false",
		`allow: source.ip.inCIDR("10.0.0.0/33")`:            "expected IP or CIDR range",
		`allow: source.ip.inCIDR(user.email)`:               "requires a string literal",
		`allow: user.claim(http.path) == []`:                "requires a string literal",
		`allow: http.header("cookie") != ""`:                "holds credentials",
		`allow: user == user`:                               "user is not a value",
		`allow: data["hr"].department == "x"`:               "no matching overload",
		`allow: now - data.fleet.last_seen < duration("1")`: "invalid duration",
		`allow: user.email.matches("(")`:                    "invalid matches argument",
		`allow: !device.approved`:                           "quote the allow expression",
		`allow: true`:                                       "expected Object (PPL) or String (CEL)",
		`allow: ""`:                                         "empty expression",
		`require: device.approved`:                          "unsupported action",
	} {
		t.Run(source, func(t *testing.T) {
			_, err := compile(t, source)
			assert.ErrorContains(t, err, want)
		})
	}
}

func TestCost(t *testing.T) {
	ids := make([]any, 5000)
	for i := range ids {
		ids[i] = strings.Repeat("g", 20) + string(rune('a'+i%26))
	}
	w := testWorld(t).with(directory.UserRecordType, "u", object(t, map[string]any{"group_ids": ids}))
	d := evaluate(t, w, Request{SessionID: "s"}, `allow: '"nobody" in user.groups.ids'`)
	assert.Equal(t, "deny", describe(d), "a large group list is not a problem by itself")
	d = evaluate(t, w, Request{SessionID: "s"}, `{allow: "user.authenticated", deny: "user.groups.ids.exists(a, user.groups.ids.exists(b, a + b == 'x'))"}`)
	assert.Equal(t, "error", describe(d))
	_, err := compile(t, `allow: user.groups.ids.exists(a, user.groups.ids.exists(b, user.groups.ids.exists(c, a == b && b == c)))`)
	assert.ErrorContains(t, err, "nesting")
}
