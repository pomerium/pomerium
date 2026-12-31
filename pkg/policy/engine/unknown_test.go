package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

func TestSourceJoinedByEmail(t *testing.T) {
	compiler, err := NewCompiler(DataSource{
		Name:    "hr",
		Schema:  map[string]string{"department": "string"},
		Resolve: ForeignKey("example.com/hr", "user.email"),
	})
	require.NoError(t, err)

	// an unverified email joins no record
	unverifiedUser := &user.User{
		Id:    "u",
		Email: "ceo@example.com",
		Claims: claims(t, map[string][]any{
			"email_verified": {false},
		}),
	}
	w := testWorld(t).
		with(recordTypeUser, "u", unverifiedUser).
		without(directory.UserRecordType, "u").
		with("example.com/hr", "ceo@example.com", object(t, map[string]any{"department": "Executive"}))

	pol, err := compileWith(compiler, `allow: has(data.hr) && data.hr.department == "Executive"`)
	require.NoError(t, err)

	d := pol.Evaluate(NewFacts(t.Context(), &Request{Now: testNow, SessionID: "s"}, w.lookup))
	assert.False(t, d.Allowed(), "an unverified email must not join a record")

	wNoUser := testWorld(t).
		without(recordTypeUser, "u").
		with(directory.UserRecordType, "u", object(t, map[string]any{"email": "blocked@example.com"})).
		with("example.com/hr", "blocked@example.com", object(t, map[string]any{"department": "Terminated"}))

	polDeny, err := compileWith(compiler, "- allow: user.authenticated\n- deny: has(data.hr)\n")
	require.NoError(t, err)

	dDeny := polDeny.Evaluate(NewFacts(t.Context(), &Request{Now: testNow, SessionID: "s"}, wNoUser.lookup))
	assert.False(t, dDeny.Allowed(), "the directory email joins the record")
}

func TestSourceWithoutClientAddress(t *testing.T) {
	w := testWorld(t).with("example.com/tor", "10.1.2.3", object(t, map[string]any{"exit": true}))
	// the client address is not known
	d := evaluate(t, w, Request{SessionID: "s", HTTP: HTTP{IP: ""}}, "- allow: user.authenticated\n- deny: has(data.tor)\n")
	assert.Equal(t, "unavailable", describe(d))
}

func TestUnknownEmailIsNotEmpty(t *testing.T) {
	// Unverified email from IdP:
	unverified := testWorld(t).
		without(directory.UserRecordType, "u").
		with(recordTypeUser, "u", &user.User{
			Id:     "u",
			Email:  "mallory@evil.com",
			Claims: claims(t, map[string][]any{"email_verified": {false}}),
		})
	d1 := evaluate(t, unverified, Request{SessionID: "s"}, `allow: user.domain != "evil.com"`)
	assert.False(t, d1.Allowed())

	// Missing user record (e.g. deleted user or service account without user record):
	noUser := testWorld(t).without(directory.UserRecordType, "u").without(recordTypeUser, "u")
	d2 := evaluate(t, noUser, Request{SessionID: "s"}, "- allow: user.authenticated\n- deny: user.email == \"alice@example.com\"\n")
	assert.Equal(t, "deny", describe(d2))
	assert.Equal(t, []string{"user.email: there is no record of this user"}, d2.Deny.Errors)
}

func TestIntField(t *testing.T) {
	_, ok := integer(float64(uint64(1) << 63))
	assert.False(t, ok)
}

func TestIntsField(t *testing.T) {
	record := object(t, map[string]any{"ids": []any{1, 7}, "none": []any{}, "text": []any{1, "7"}, "half": []any{1.5}, "one": 1})
	w := testWorld(t).with("example.com/host", "u", record)
	c, err := NewCompiler(DataSource{Name: "host", Resolve: ForeignKey("example.com/host", "user.id"), Schema: map[string]string{
		"ids": "ints", "none": "ints", "text": "ints", "half": "ints", "one": "ints",
	}})
	require.NoError(t, err)
	for expr, want := range map[string]string{
		"7 in data.host.ids": "allow", "8 in data.host.ids": "deny", "size(data.host.none) == 0": "allow",
		"1 in data.host.text": "error", "1 in data.host.half": "error", "1 in data.host.one": "error",
	} {
		p, err := compileWith(c, "allow: "+expr)
		require.NoError(t, err, expr)
		assert.Equal(t, want, describe(p.Evaluate(NewFacts(t.Context(), &Request{Now: testNow, SessionID: "s"}, w.lookup))), expr)
	}
	_, err = compileWith(c, `allow: '"7" in data.host.ids'`)
	assert.Error(t, err, "a number is not text")
}

func TestMalformedFleetMapping(t *testing.T) {
	compiler, err := NewCompiler(DataSource{Name: "fleet", Resolve: FleetDM})
	require.NoError(t, err)

	certPEM, sha1Hex := makeSelfSignedCert(t, "alice@example.com")

	wWrongType := testWorld(t).with(recordTypeFleetCertificate, sha1Hex, structpb.NewStringValue("corrupt"))
	wNumericHostID := testWorld(t).with(recordTypeFleetCertificate, sha1Hex, object(t, map[string]any{"host_id": 42}))

	pol, err := compileWith(compiler, "- allow: user.authenticated\n- deny: has(data.fleet) && data.fleet.failing_policies > 0\n")
	require.NoError(t, err)

	req := Request{
		Now: testNow, SessionID: "s", ValidClientCertificate: true, VerifiedClientCertificate: true,
		HTTP: HTTP{ClientCertificate: ClientCertificate{Presented: true, Leaf: certPEM}},
	}
	d1 := pol.Evaluate(NewFacts(t.Context(), &req, wWrongType.lookup))
	d2 := pol.Evaluate(NewFacts(t.Context(), &req, wNumericHostID.lookup))
	assert.Equal(t, "unavailable", describe(d1))
	assert.Equal(t, "unavailable", describe(d2))
}

func makeSelfSignedCert(t *testing.T, email string) (pemStr string, sha1Hex string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader,
		&x509.Certificate{SerialNumber: big.NewInt(1), EmailAddresses: []string{email}},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	require.NoError(t, err)
	sum := sha1.Sum(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), hex.EncodeToString(sum[:])
}

func TestSourceJoinedByHeader(t *testing.T) {
	for _, key := range []string{"request.headers.Cookie", "request/headers/authorization", "request.headers.X-Pomerium-Jwt-Assertion", "request.headers.", "request.headers.a b"} {
		assert.Error(t, CheckForeignKey(key), key)
	}
	for key, header := range map[string]string{"request.headers.x-tenant": "X-Tenant", "request.headers.X-Org.Id": "X-Org.id", "request/headers/X-Tenant": "X-Tenant"} {
		require.NoError(t, CheckForeignKey(key), key)
		compiler, err := NewCompiler(DataSource{Name: "blocked", Resolve: ForeignKey("example.com/blocked", key)})
		require.NoError(t, err)
		r, err := compileExpression(compiler.env, compiler.sources, "has(data.blocked)")
		require.NoError(t, err)
		w := testWorld(t).with("example.com/blocked", "evil", object(t, map[string]any{"reason": "suspended"}))
		f := NewFacts(t.Context(), &Request{HTTP: HTTP{Headers: map[string]string{header: "evil"}}}, w.lookup)
		assert.Equal(t, yes, r.evaluate(f, parser.ActionDeny).value, key)
	}
}

func TestObjectLiterals(t *testing.T) {
	for _, src := range []string{"pomerium.user{authenticated: true}.authenticated", "pomerium.data{}.hr.department == 'x'"} {
		_, err := compile(t, "allow: '"+strings.ReplaceAll(src, "'", "''")+"'")
		assert.ErrorContains(t, err, "cannot create an object", src)
	}
}

// The explanation starts with what the client sees.
func TestExplainMatchesResponse(t *testing.T) {
	for src, want := range map[string]string{
		"- allow: source.ip.inCIDR('10.0.0.0/8')\n- deny: 'user.email == \"evil@example.com\"'": "sign-in needed",
		"- allow: {and: [{accept: true}]}\n- deny: {and: [{invalid_client_certificate: true}]}": "refused: no valid client certificate",
		"- allow: 'true'\n- deny: has(data.tor)":                                                "refused: a deny rule could not be checked",
	} {
		w := testWorld(t).with("example.com/tor", "10.1.2.3", nil)
		f := NewFacts(t.Context(), &Request{Now: testNow, HTTP: HTTP{IP: "10.1.2.3"}}, w.lookup)
		assert.Equal(t, want, Explain(mustCompile(t, src), f).Outcome, src)
	}
	for src, want := range map[string]string{
		`allow: '"eng" in user.groups.ids'`: "refused: an allow rule could not be checked",
		`allow: ssh.access_approved`:        "approval needed",
	} {
		f := NewFacts(t.Context(), &Request{Now: testNow, SessionID: "s", SSH: SSH{Username: "a"}}, testWorld(t).without(directory.UserRecordType, "u").lookup)
		assert.Equal(t, want, Explain(mustCompile(t, src), f).Outcome, src)
	}
	f := NewFacts(t.Context(), &Request{Now: testNow, SessionID: "s", HTTP: HTTP{IP: "10.1.2.3"}}, testWorld(t).lookup)
	s := mustCompile(t, "allow: data.tor.nope == 1")
	d := s.Evaluate(f)
	require.NotEmpty(t, d.Allow.Errors)
	assert.Contains(t, Explain(s, f).String(), d.Allow.Errors[0])
}

func TestVisibleWithDeny(t *testing.T) {
	mayAllow := func(f *Facts, sources ...string) bool { return mustCompile(t, sources...).(*CEL).MayAllow(f) }
	known := NewFacts(t.Context(), &Request{Now: testNow, SessionID: "s"}, testWorld(t).lookup)
	stranger := NewFacts(t.Context(), &Request{Now: testNow, SessionID: "s"}, testWorld(t).without(directory.UserRecordType, "u").lookup)
	const allow, onlyAdmins = "allow: user.authenticated", "deny: '!(\"engineering\" in user.groups.ids)'"
	assert.True(t, mayAllow(known, allow, onlyAdmins))
	assert.False(t, mayAllow(stranger, allow, onlyAdmins))
	assert.False(t, mayAllow(NewFacts(t.Context(), &Request{Now: testNow}, testWorld(t).lookup), "allow: 'true'", onlyAdmins), "nobody is signed in")
	assert.True(t, mayAllow(known, allow, "deny: http.method == 'POST'"))
}

func TestSourceJoinedByCertificate(t *testing.T) {
	certPEM, sha1Hex := makeSelfSignedCert(t, "alice@example.com")
	blk, _ := pem.Decode([]byte(certPEM))
	require.NotNil(t, blk)
	sha256Sum := sha256.Sum256(blk.Bytes)
	sha256Hex := hex.EncodeToString(sha256Sum[:])

	compiler, err := NewCompiler(
		DataSource{Name: "fleet", Resolve: FleetDM},
		DataSource{Name: "certs", Resolve: ForeignKey("example.com/certs", "request.client_certificate.fingerprint")},
	)
	require.NoError(t, err)

	w := testWorld(t).
		with(recordTypeFleetCertificate, sha1Hex, object(t, map[string]any{"host_id": "h1"})).
		with(recordTypeFleetHost, "h1", object(t, map[string]any{"failing_policies_count": 0})).
		with("example.com/certs", sha256Hex, object(t, map[string]any{"role": "admin"}))

	req := &Request{
		Now:                       testNow,
		ValidClientCertificate:    false,
		VerifiedClientCertificate: false,
		HTTP: HTTP{
			ClientCertificate: ClientCertificate{
				Presented: true,
				Leaf:      certPEM,
			},
		},
	}

	polCert, err := compileWith(compiler, `allow: '"alice@example.com" in cert.emails'`)
	require.NoError(t, err)
	assert.False(t, polCert.Evaluate(NewFacts(t.Context(), req, w.lookup)).Allowed())

	polFleet, err := compileWith(compiler, `allow: has(data.fleet) && data.fleet.failing_policies_count == 0`)
	require.NoError(t, err)
	assert.False(t, polFleet.Evaluate(NewFacts(t.Context(), req, w.lookup)).Allowed())

	polFP, err := compileWith(compiler, `allow: has(data.certs) && data.certs.role == "admin"`)
	require.NoError(t, err)
	assert.False(t, polFP.Evaluate(NewFacts(t.Context(), req, w.lookup)).Allowed())

	req.VerifiedClientCertificate = true
	for _, p := range []Policy{polCert, polFleet, polFP} {
		assert.True(t, p.Evaluate(NewFacts(t.Context(), req, w.lookup)).Allowed())
	}
}

// A record of the wrong type cannot clear a deny rule.
func TestWrongTypeRecords(t *testing.T) {
	corrupt := structpb.NewStringValue("corrupt")
	for name, w := range map[string]world{
		"directory": testWorld(t).with(directory.UserRecordType, "u", corrupt),
		"user":      testWorld(t).without(directory.UserRecordType, "u").with(recordTypeUser, "u", corrupt),
	} {
		for _, source := range []string{
			"- allow: user.authenticated\n- deny: user.email == \"blocked@evil.com\"",
			"- allow: {and: [{authenticated_user: true}]}\n- deny: {and: [{email: blocked@evil.com}]}",
		} {
			assert.Equal(t, "unavailable", describe(evaluate(t, w, Request{SessionID: "s"}, source)), "%s: %s", name, source)
		}
	}
	w := testWorld(t).with(directory.UserRecordType, "u", corrupt)
	assert.Equal(t, "unavailable", describe(evaluate(t, w, Request{SessionID: "s"}, "- allow: {and: [{authenticated_user: true}]}\n- deny: {and: [{groups: {has: contractors}}]}")))
	w = testWorld(t).with(recordTypeDataSource, "example.com/hr", corrupt)
	assert.Equal(t, "unavailable", describe(evaluate(t, w, Request{SessionID: "s"}, "- allow: {and: [{authenticated_user: true}]}\n- deny: {and: [{record: {type: example.com/hr, exists: true}}]}")))
}

func TestExpiryUsesRequestTime(t *testing.T) {
	expires := testNow.Add(time.Hour)
	w := testWorld(t).with(recordTypeSession, "s", &session.Session{Id: "s", UserId: "u", ExpiresAt: timestamppb.New(expires)})
	for now, want := range map[time.Time]string{testNow: "allow", expires.Add(time.Second): "sign in"} {
		assert.Equal(t, want, describe(evaluate(t, w, Request{SessionID: "s", Now: now}, "allow: user.authenticated")))
	}
}

// The PPL record criterion keeps its own way to resolve a key, whatever named
// data sources do.
func TestRecordCriterionKey(t *testing.T) {
	w := testWorld(t).without(directory.UserRecordType, "u").
		with(recordTypeUser, "u", &user.User{Id: "u", Email: "a@example.com", Claims: claims(t, map[string][]any{"email_verified": {false}})}).
		with(recordTypeDataSource, "example.com/hr", object(t, map[string]any{"foreignKey": "user.email"})).
		with("example.com/hr", "a@example.com", object(t, map[string]any{"team": "ops"}))
	assert.Equal(t, "allow", describe(evaluate(t, w, Request{SessionID: "s"}, "allow: {and: [{record: {type: example.com/hr, field: team, is: ops}}]}")))
}

func TestUnverifiedEmailInSource(t *testing.T) {
	w := testWorld(t).without(directory.UserRecordType, "u").
		with(recordTypeUser, "u", &user.User{Id: "u", Email: "a@example.com", Claims: claims(t, map[string][]any{"email_verified": {false}})})
	compiler, err := NewCompiler(DataSource{Name: "hr", Resolve: ForeignKey("example.com/hr", "user.email")})
	require.NoError(t, err)
	r, err := compileExpression(compiler.env, compiler.sources, "has(data.hr)")
	require.NoError(t, err)
	o := r.evaluate(NewFacts(t.Context(), &Request{SessionID: "s"}, w.lookup), parser.ActionAllow)
	assert.Equal(t, []criteria.Reason{criteria.ReasonEmailUnauthorized}, o.reasons)
	assert.Equal(t, []string{"data.hr: the identity provider has not verified the email address"}, o.notes)
}

func TestNamesCELCannotSelect(t *testing.T) {
	for _, src := range []DataSource{{Name: "in"}, {Name: "null"}, {Name: "x", Schema: map[string]string{"a.b": "any"}}, {Name: "x", Schema: map[string]string{"true": "any"}}, {Name: "x", Schema: map[string]string{"": "any"}}} {
		_, err := NewCompiler(src)
		assert.Error(t, err, "%+v", src)
	}
}

func TestSourceIsNotAValue(t *testing.T) {
	for _, src := range []string{`data.hr == data.hr`, `[data.hr].exists(x, x.department == "a")`, `(user.authenticated ? data.hr : data.hr).department == "a"`} {
		_, err := compile(t, fmt.Sprintf("allow: %q", src))
		assert.ErrorContains(t, err, "data.hr is not a value", src)
	}
	assert.NotContains(t, fmt.Sprintf("%v", &typedRecord{fields: map[string]any{"salary": 250000}}), "250000")
}

func TestVisibleReadsOnlyTheUser(t *testing.T) {
	var read []string
	w := testWorld(t)
	f := NewFacts(t.Context(), &Request{Now: testNow, SessionID: "s"}, func(ctx context.Context, typ, id string) (proto.Message, error) {
		read = append(read, typ)
		return w.lookup(ctx, typ, id)
	})
	p, err := compile(t, `allow: '"engineering" in user.groups.ids && has(data.hr) && device.approved'`)
	require.NoError(t, err)
	assert.True(t, p.(*CEL).MayAllow(f))
	assert.Contains(t, read, directory.UserRecordType)
	for _, typ := range []string{"example.com/hr", recordTypeCredential, recordTypeEnrollment} {
		assert.NotContains(t, read, typ)
	}
}

func TestSourceKeyCause(t *testing.T) {
	compiler, err := NewCompiler(DataSource{Name: "geo", Resolve: ForeignKey("example.com/geo", "request.ip")})
	require.NoError(t, err)
	r, err := compileExpression(compiler.env, compiler.sources, "has(data.geo)")
	require.NoError(t, err)
	assert.Equal(t, []string{"data.geo: the client address is not known"}, r.evaluate(NewFacts(t.Context(), &Request{}, testWorld(t).lookup), parser.ActionAllow).notes)
}

func TestApprovalComesLast(t *testing.T) {
	approval := criteria.NewReasons(criteria.ReasonSSHAccessRequestRequired)
	for _, src := range []string{
		"- allow: '\"engineering\" in user.groups.ids'\n- allow: ssh.access_approved",
		"- allow: user.authenticated\n- allow: ssh.access_approved",
	} {
		d := evaluate(t, testWorld(t), Request{SSH: SSH{Username: "alice"}}, src)
		assert.True(t, d.Allow.Reasons.Has(criteria.ReasonUserUnauthenticated), "sign in first: %s", src)
		assert.Equal(t, AnswerSignIn, d.Answer(), src)
	}
	noDevice := testWorld(t).with(recordTypeSession, "s", &session.Session{Id: "s", UserId: "u"})
	d := evaluate(t, noDevice, Request{SessionID: "s", SSH: SSH{Username: "alice"}}, "- allow: device.approved\n- allow: ssh.access_approved")
	assert.True(t, d.Allow.Reasons.Has(criteria.ReasonDeviceUnauthenticated), "register the device first")

	const other = `user.email == "boss@example.com"`
	for _, src := range []string{
		"allow: ssh.access_approved || " + other,
		"- allow: ssh.access_approved\n- allow: " + other,
	} {
		d := evaluate(t, testWorld(t), Request{SessionID: "s", SSH: SSH{Username: "alice"}}, src)
		assert.Equal(t, approval, d.Allow.Reasons, src)
		assert.Equal(t, AnswerApproval, d.Answer(), src)
	}
}

// Approving the device would not help someone whom no allow rule admits.
func TestDeviceIsNotTheProblem(t *testing.T) {
	w := testWorld(t).with(recordTypeEnrollment, "e", &device.Enrollment{Id: "e"})
	for allow, want := range map[string]bool{`"sales" in user.groups.ids`: false, `"engineering" in user.groups.ids`: true, `"engineering" in user.groups.ids && device.approved`: true} {
		d := evaluate(t, w, Request{SessionID: "s"}, fmt.Sprintf("- allow: %q\n- deny: '!device.approved'", allow))
		assert.False(t, d.Allowed())
		assert.Equal(t, want, d.Allow.Reasons.Union(d.Deny.Reasons).Has(criteria.ReasonDeviceUnauthorized), allow)
	}
}

func TestRecordWithoutIdentity(t *testing.T) {
	w := testWorld(t).
		with(recordTypeSession, "s", nil).
		with(recordTypeDataSource, "example.com/geo", object(t, map[string]any{"foreignKey": "request.ip"})).
		with("example.com/geo", "10.1.2.3", object(t, map[string]any{"country": "FR"}))
	for country, allowed := range map[string]bool{"FR": true, "US": false} {
		d := evaluate(t, w, Request{SessionID: "s", HTTP: HTTP{IP: "10.1.2.3"}},
			"allow: {and: [{record: {type: example.com/geo, field: country, is: "+country+"}}]}")
		assert.Equal(t, allowed, d.Allowed())
		assert.False(t, d.Allow.Reasons.Has(criteria.ReasonUserUnauthenticated), "signing in would not help")
		assert.Equal(t, !allowed, d.Allow.Reasons.Has(criteria.ReasonDataUnavailable))
	}
}

func TestTimeZones(t *testing.T) {
	for zone, ok := range map[string]bool{"America/New_York": true, "UTC": true, "-08:00": true, "America/NewYork": false} {
		_, err := compile(t, fmt.Sprintf("allow: now.getHours('%s') < 17 && now.getDayOfWeek('%s') < 6", zone, zone))
		assert.Equal(t, ok, err == nil, "%s: %v", zone, err)
	}
}

// While a source is down, a rule that also depends on the user still asks. A rule
// that only depends on the source does not.
func TestPromptsDuringOutage(t *testing.T) {
	down := testWorld(t).with("example.com/tor", "10.1.2.3", nil)
	for _, tc := range []struct{ source, sessionID, want string }{
		{`allow: has(data.tor) || user.id == "u"`, "", "sign in"},
		{`allow: has(data.tor) && user.id == "u"`, "", "sign in"},
		{`allow: (has(data.tor) || user.id == "u") && http.method == "GET"`, "", "sign in"},
		{`allow: (has(data.tor) || user.id == "u") == true`, "", "sign in"},
		{`allow: user.id == data.tor.id`, "", "sign in"},
		{`allow: '!(has(data.tor) || user.id == "x")'`, "", "sign in"},
		{`allow: '!(has(data.tor) && user.id == "x")'`, "", "sign in"},
		{`allow: 'int(http.header("X-Level")) > 3 && user.authenticated'`, "", "sign in"},
		{"- allow: 'true'\n- deny: has(data.tor) || \"contractors\" in user.groups.ids", "", "sign in"},
		{"- allow: 'true'\n- deny: has(data.tor)\n- deny: '\"contractors\" in user.groups.ids'", "", "unavailable"},
		{"- allow: 'true'\n- deny: has(data.tor) && \"contractors\" in user.groups.ids", "", "sign in"},
		{"- allow: user.authenticated && device.approved\n- deny: has(data.tor)\n- deny: '!device.approved'", "bare", "unavailable"},
	} {
		d := evaluate(t, down, Request{SessionID: tc.sessionID, HTTP: HTTP{IP: "10.1.2.3", Method: "GET"}}, tc.source)
		reasons := d.Allow.Reasons.Union(d.Deny.Reasons)
		got := "unavailable"
		if firstPrompt(slices.Collect(maps.Keys(reasons))) != "" {
			got = "sign in"
		} else {
			assert.True(t, reasons.Has(criteria.ReasonDataUnavailable) || reasons.Has(criteria.ReasonCELError), tc.source)
		}
		assert.Equal(t, tc.want, got, "%s: %v", tc.source, reasons.Strings())
		assert.False(t, d.Allowed(), tc.source)
	}
}

func TestClientAddress(t *testing.T) {
	w := testWorld(t).with("example.com/geo", "10.1.2.3", object(t, map[string]any{"ip": "not-an-ip"}))
	for _, tc := range []struct {
		ip, deny string
		denied   bool
	}{
		{"fe80::1%eth0", `source.ip.inCIDR("fe80::/10")`, true},
		{"fe80::1%eth0", `source.ip.inCIDR("10.0.0.0/8")`, false},
		{"::ffff:10.0.0.1", `source.ip.inCIDR("10.0.0.0/8")`, true},
		{"10.0.0.1:443", `source.ip.inCIDR("192.168.0.0/16")`, true},
		{"10.0.0.1:443", `has(data.tor)`, true},
		{"10.1.2.3", `has(data.geo) && data.geo.ip.inCIDR("10.0.0.0/8")`, true},
		{"::ffff:10.1.2.3", `has(data.geo)`, true},
	} {
		d := evaluate(t, w, Request{SessionID: "s", HTTP: HTTP{IP: tc.ip}}, "- allow: user.authenticated\n- deny: '"+tc.deny+"'")
		assert.Equal(t, tc.denied, d.Deny.Value, "%s: %s", tc.ip, tc.deny)
	}
}

func TestSessionWithoutUser(t *testing.T) {
	w := testWorld(t).with(recordTypeServiceAccount, "sa", &user.ServiceAccount{Id: "sa"})
	for _, src := range []string{
		`allow: "!user.authenticated"`,
		`allow: 'user.authenticated ? false : true'`,
		"- allow: 'true'\n- deny: user.authenticated",
		"- allow: 'true'\n- deny: has(data.hr)",
	} {
		d := evaluate(t, w, Request{SessionID: "sa"}, src)
		assert.False(t, d.Allowed(), src)
		assert.True(t, d.Allow.Reasons.Union(d.Deny.Reasons).Has(criteria.ReasonUserUnauthorized), src)
	}
}

func TestHeaderNames(t *testing.T) {
	for _, name := range []string{":path", "", "a b"} {
		_, err := compile(t, `allow: 'http.header("`+name+`") == "x"'`)
		assert.ErrorContains(t, err, "does not name a header", name)
	}
}

func TestApprovalBesideAnOutage(t *testing.T) {
	down := testWorld(t).with("example.com/tor", "10.1.2.3", nil)
	for _, tc := range []struct {
		source string
		want   bool
	}{
		{`allow: has(data.tor) || ssh.access_approved`, true},
		{"- allow: has(data.tor)\n- allow: ssh.access_approved", true},
		{"- allow: user.authenticated\n- deny: has(data.tor) && !ssh.access_approved", true},
		{"- allow: has(data.tor)\n- allow: http.method == \"POST\"", false},
		{"- allow: ssh.access_approved\n- deny: has(data.tor)", false},
		{"- allow: http.method == \"POST\"\n- deny: '!ssh.access_approved'", false},
	} {
		d := evaluate(t, down, Request{SessionID: "s", HTTP: HTTP{IP: "10.1.2.3"}, SSH: SSH{Username: "alice"}}, tc.source)
		assert.Equal(t, tc.want, d.Answer() == AnswerApproval, tc.source)
		assert.False(t, d.Allowed(), tc.source)
	}
}

func TestFunctionsBelongToTheContext(t *testing.T) {
	c, err := NewCompiler(DataSource{Name: "raw", Resolve: ForeignKey("example.com/raw", "request.ip")})
	require.NoError(t, err)
	for _, expr := range []string{
		`data.raw.header("X-Foo") == "a"`, `mcp.arguments.header("X-Foo") == "a"`, `user.header("X-Foo") == "a"`,
		`"a" in data.raw.claim("roles")`, `data.raw.signedBy("ssh-ed25519 AAAA")`,
	} {
		_, err = compileWith(c, "allow: '"+expr+"'")
		assert.ErrorContains(t, err, "nothing else has this function", expr)
	}
}

// A branch that does not matter for this request is not evaluated.
func TestBranchThatDoesNotMatter(t *testing.T) {
	down := testWorld(t).with("example.com/tor", "10.1.2.3", nil)
	loop := `(http.method == "POST" && mcp.arguments.items.exists(a, mcp.arguments.items.exists(b, a == b)))`
	req := Request{
		SessionID: "s", HTTP: HTTP{IP: "10.1.2.3", Method: "GET"}, SSH: SSH{Username: "alice"},
		MCP: MCP{Method: "tools/call", ToolCall: true, Tool: "t", Arguments: map[string]any{"items": make([]any, 1500)}},
	}
	d := evaluate(t, down, req, "- allow: user.authenticated\n- deny: '"+loop+" || !ssh.access_approved'")
	assert.Equal(t, AnswerApproval, d.Answer())
	req.SessionID = ""
	d = evaluate(t, down, req, "- allow: 'true'\n- deny: '"+loop+" || has(data.tor)'")
	assert.Equal(t, criteria.NewReasons(criteria.ReasonDataUnavailable), d.Deny.Reasons)

	d = evaluate(t, down, req, `allow: '(http.method == "POST" && has(data.tor)) || (int(http.header("X-Level")) > 3)'`)
	assert.Equal(t, criteria.NewReasons(criteria.ReasonCELError), d.Allow.Reasons)
	assert.Equal(t, []string{"the expression failed"}, d.Allow.Errors)
}

// An error of cel-go can quote the value that caused it, and errors are logged.
func TestErrorsDoNotQuoteValues(t *testing.T) {
	w := testWorld(t).
		with(recordTypeSession, "s", &session.Session{Id: "s", UserId: "u", Claims: claims(t, map[string][]any{"x": {"SECRET/1"}})}).
		with("example.com/geo", "10.1.2.3", object(t, map[string]any{"ip": "SECRET/2"}))
	for _, expr := range []string{
		`timestamp(user.claim("x")[0]) < now`,
		`now.getHours(user.claim("x")[0]) > 1`,
		`{"a": 1}[user.claim("x")[0]] == 1`,
		`data.geo.ip.inCIDR("10.0.0.0/8")`,
	} {
		policy, err := compile(t, "allow: '"+expr+"'")
		require.NoError(t, err)
		f := NewFacts(t.Context(), &Request{SessionID: "s", HTTP: HTTP{IP: "10.1.2.3"}}, w.lookup)
		d := policy.Evaluate(f)
		assert.Equal(t, []string{"the expression failed"}, d.Allow.Errors, expr)
		assert.Contains(t, Explain(policy, f).String(), "SECRET/", "an explanation says what failed: %s", expr)
	}
}

func TestServiceAccountWithoutUserRecord(t *testing.T) {
	w := testWorld(t).with(recordTypeServiceAccount, "sa", &user.ServiceAccount{Id: "sa", UserId: "robot"})
	d := evaluate(t, w, Request{SessionID: "sa"}, `allow: '"ops" in user.claim("roles")'`)
	assert.Equal(t, "deny", describe(d), "trying again would not help")
	assert.Equal(t, []string{"user.claim: there is no record of this user"}, d.Allow.Errors)
	assert.Equal(t, "allow", describe(evaluate(t, w, Request{SessionID: "sa"}, `allow: user.id == "robot"`)))
}

func TestSSHApprovalOverHTTP(t *testing.T) {
	web := Request{SessionID: "s", HTTP: HTTP{Method: "GET"}}
	for policy, want := range map[string]string{
		`allow: "!ssh.access_approved"`:                                 "deny",
		`allow: ssh.access_approved`:                                    "deny",
		`allow: ssh.access_approved || user.authenticated`:              "allow",
		"- allow: user.authenticated\n- deny: \"!ssh.access_approved\"": "deny",
	} {
		assert.Equal(t, want, describe(evaluate(t, testWorld(t), web, policy)), policy)
	}
}

// A PPL deny that cannot be checked refuses. Signing in would not change that.
func TestPPLUnknownDenyDoesNotAsk(t *testing.T) {
	outage := testWorld(t).
		with(recordTypeDataSource, "example.com/tor", object(t, map[string]any{"foreignKey": "request.ip"})).
		with("example.com/tor", "10.1.2.3", nil)
	const tor, evil = "{record: {type: example.com/tor, exists: true}}", "{email: evil@example.com}"
	for _, denies := range []string{
		"- deny: {and: [" + tor + "]}\n- deny: {and: [" + evil + "]}",
		"- deny: {or: [" + tor + ", " + evil + "]}",
	} {
		d := evaluate(t, outage, Request{HTTP: HTTP{IP: "10.1.2.3"}}, "- allow: {and: [{accept: true}]}\n"+denies)
		assert.Equal(t, "unavailable", describe(d), denies)
	}
	d := evaluate(t, outage, Request{HTTP: HTTP{IP: "10.1.2.3"}},
		"allow: {and: [{accept: true}]}\ndeny: {and: ["+tor+"]}", "deny: {and: ["+evil+"]}")
	assert.Equal(t, "unavailable", describe(d), "in two policies")
	d = evaluate(t, outage, Request{HTTP: HTTP{IP: "10.1.2.3"}}, "allow: {or: ["+tor+", {authenticated_user: true}]}")
	assert.Equal(t, "sign in", describe(d), "an allow can still match")
}

func TestSourceIPForms(t *testing.T) {
	const policy = "- allow: 'true'\n- deny: source.ip == '10.0.0.1'"
	for ip, want := range map[string]string{"10.0.0.1": "deny", "::ffff:10.0.0.1": "deny", "10.0.0.2": "allow", "": "unavailable"} {
		assert.Equal(t, want, describe(evaluate(t, testWorld(t), Request{HTTP: HTTP{IP: ip}}, policy)), ip)
	}
	d := evaluate(t, testWorld(t), Request{HTTP: HTTP{IP: "2001:0DB8::1"}}, `allow: source.ip == "2001:db8::1"`)
	assert.True(t, d.Allowed())
}

func TestDirectoryNull(t *testing.T) {
	w := testWorld(t).with(directory.UserRecordType, "u", object(t, map[string]any{"email": nil, "group_ids": []any{"g"}}))
	w = w.with(recordTypeUser, "u", &user.User{Id: "u", Email: "alice@example.com"})
	assert.Equal(t, "allow", describe(evaluate(t, w, Request{SessionID: "s"}, `allow: user.domain == "example.com" && user.email == "alice@example.com"`)))

	noGroups := testWorld(t).with(directory.UserRecordType, "u", object(t, map[string]any{"group_ids": nil}))
	for _, field := range []string{"ids", "names"} {
		assert.Equal(t, "allow", describe(evaluate(t, noGroups, Request{SessionID: "s"}, "- allow: user.authenticated\n- deny: '\"contractors\" in user.groups."+field+"'")))
	}

	const names = "- allow: user.authenticated\n- deny: '\"contractors\" in user.groups.names'"
	for name, want := range map[any]string{"eng": "allow", 123.0: "unavailable", nil: "deny"} {
		w := w.with(directory.GroupRecordType, "g", object(t, map[string]any{"name": name}))
		assert.Equal(t, want, describe(evaluate(t, w, Request{SessionID: "s"}, names)), "%v", name)
	}
}
