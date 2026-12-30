package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

// A loop variable named after part of the context would hide it from the check
// for unknown facts.
func TestShadowedContext(t *testing.T) {
	compiler, err := NewCompiler(testSources()...)
	require.NoError(t, err)
	for _, expr := range []string{
		`mcp.arguments.items.exists(data, data.id == "a")`,
		`["x"].exists(user, .user.email != "evil@x.com")`,
		`["x"].exists(data, has(.data.tor))`,
		`["x"].exists(device, !.device.approved)`,
		`[timestamp("2020-01-01T00:00:00Z")].exists(now, now < timestamp("2021-01-01T00:00:00Z"))`,
		`["x"].exists(x, ["y"].all(user, true))`,
	} {
		_, err := compileExpression(compiler.env, compiler.sources, expr)
		assert.Error(t, err, expr)
	}
	// without a loop variable to escape from, the dot changes nothing
	r, err := compileExpression(compiler.env, compiler.sources, `.user.email != "evil@x.com"`)
	require.NoError(t, err)
	assert.Equal(t, unknown, r.evaluate(NewFacts(t.Context(), new(Request), testWorld(t).lookup), parser.ActionAllow).value)
}

// Data that is present but unreadable must not clear a deny.
func TestUnreadableData(t *testing.T) {
	req := Request{SessionID: "s", HTTP: HTTP{IP: "10.1.2.3"}}
	w := testWorld(t)
	for name, tc := range map[string]struct {
		world  world
		req    Request
		policy string
	}{
		"groups are not a list":   {w.with(directory.UserRecordType, "u", object(t, map[string]any{"group_ids": "contractors"})), req, `deny: '"contractors" in user.groups.ids'`},
		"a group is not a string": {w.with(directory.UserRecordType, "u", object(t, map[string]any{"group_ids": []any{7}})), req, `deny: '"contractors" in user.groups.ids'`},
		"email is not a string":   {w.with(directory.UserRecordType, "u", object(t, map[string]any{"email": []any{"evil@x"}})), req, `deny: user.email == "evil@x"`},
		"user record has a type":  {w.with(directory.UserRecordType, "u", nil).with(recordTypeUser, "u", structpb.NewStringValue("x")), req, `deny: user.email == "evil@x"`},
		"no client address":       {w, Request{SessionID: "s"}, `deny: '!source.ip.inCIDR("10.0.0.0/8")'`},
		"user record is missing":  {w.without(recordTypeUser, "u"), req, `deny: has(data.hr)`},
	} {
		d := evaluate(t, tc.world, tc.req, "- allow: \"true\"\n- "+tc.policy)
		assert.False(t, d.Allowed(), name)
	}
}

func TestForeignKeyErrors(t *testing.T) {
	for _, key := range []string{"", "request", "request.IP", "req.ip", "request.client_ip", "user.emial", "session.nope", "user.claims.tenant"} {
		assert.Error(t, CheckForeignKey(key), key)
	}
	for _, key := range []string{"request.ip", "request/headers/X-Tenant", "request.client_certificate.fingerprint", "user.id", "session.user_id", "session.id"} {
		assert.NoError(t, CheckForeignKey(key), key)
	}
	compiler, err := NewCompiler(DataSource{Name: "x", Resolve: ForeignKey("example.com/x", "user.claims.tenants")})
	require.NoError(t, err)
	w := testWorld(t).with(recordTypeUser, "u", &user.User{Id: "u", Claims: map[string]*structpb.ListValue{"tenants": {Values: []*structpb.Value{structpb.NewStringValue("a")}}}})
	r, err := compileExpression(compiler.env, compiler.sources, "has(data.x)")
	require.NoError(t, err)
	assert.Equal(t, unknown, r.evaluate(NewFacts(t.Context(), &Request{SessionID: "s"}, w.lookup), parser.ActionDeny).value)
}

// The certificate context is empty unless the certificate was verified.
func TestUnverifiedCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader,
		&x509.Certificate{SerialNumber: big.NewInt(1), EmailAddresses: []string{"admin@example.com"}},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	require.NoError(t, err)
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for verified, want := range map[bool]string{true: "allow", false: "deny"} {
		req := Request{ValidClientCertificate: true, VerifiedClientCertificate: verified, HTTP: HTTP{ClientCertificate: ClientCertificate{Presented: true, Leaf: leaf}}}
		assert.Equal(t, want, describe(evaluate(t, testWorld(t), req, `allow: '"admin@example.com" in cert.emails'`)))
	}
}

func TestAmbiguousEmailAddress(t *testing.T) {
	for email, want := range map[string]string{
		"a@example.com":          "example.com",
		`"a@b"@example.com`:      "example.com",
		"Name <a@example.com>":   "",
		"":                       "",
		"a@example.com (note)":   "ambiguous",
		"a..b@example.com":       "ambiguous",
		"a@example.com(x@y.com)": "ambiguous",
	} {
		domain, ok, status := domainOf(email)
		if want == "ambiguous" {
			assert.Equal(t, StatusUnavailable, status, email)
			continue
		}
		assert.Equal(t, StatusFound, status, email)
		assert.Equal(t, want, domain, email)
		assert.Equal(t, want != "", ok, email)
	}
}

// The error page explains the policies that refused.
func TestUnknownDenyIsTraced(t *testing.T) {
	w := testWorld(t).without(recordTypeUser, "u")
	d := evaluate(t, w, Request{SessionID: "s"},
		`allow: "true"`,
		`deny: user.email == "x"`,
		"- allow: http.method == \"PUT\"\n- deny: user.email == \"x\"",
		`deny: http.method == "PUT"`,
	)
	assert.False(t, d.Allowed())
	for i, want := range []bool{false, true, true, false} {
		assert.Equal(t, want, d.Policies[i].Deny, i)
	}
}
