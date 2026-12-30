package portal_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/proxy/portal"
)

func TestCheckRouteAccess(t *testing.T) {
	t.Parallel()

	u1 := portal.User{}
	u2 := portal.User{SessionID: "s2", UserID: "u2", Email: "u2@example.com", Groups: []string{"g2"}}

	for _, tc := range []struct {
		name  string
		user  portal.User
		route *config.Policy
	}{
		{"no ppl", u1, &config.Policy{}},
		{"allow_any_authenticated_user", u1, &config.Policy{AllowAnyAuthenticatedUser: true}},
		{"allowed_domains", u2, &config.Policy{AllowedDomains: []string{"not.example.com"}}},
		{"allowed_users", u2, &config.Policy{AllowedUsers: []string{"u3"}}},
		{"not conditionals", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"not": [{"accept": 1}]}}`)}},
		{"nor conditionals", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"nor": [{"accept": 1}]}}`)}},
		{"and conditionals", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"and": [{"accept": 1}, {"accept": 1}]}}`)}},
		{"authenticated_user", u1, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"or": [{"authenticated_user": 1}]}}`)}},
		{"domain", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"or": [{"domain": "not.example.com"}]}}`)}},
		{"email", u1, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"or": [{"email": "u2@example.com"}]}}`)}},
		{"groups", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"or": [{"groups": {"has": "g3"}}]}}`)}},
	} {
		assert.False(t, portal.CheckRouteAccess(tc.user, tc.route, nil), "%s: should deny access for %v to %v",
			tc.name, tc.user, tc.route)
	}

	for _, tc := range []struct {
		name  string
		user  portal.User
		route *config.Policy
	}{
		{"allow_public_unauthenticated_access", u1, &config.Policy{AllowPublicUnauthenticatedAccess: true}},
		{"allow_any_authenticated_user", u2, &config.Policy{AllowAnyAuthenticatedUser: true}},
		{"allowed_domains", u2, &config.Policy{AllowedDomains: []string{"example.com"}}},
		{"allowed_users", u2, &config.Policy{AllowedUsers: []string{"u2"}}},
		{"and conditionals", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"and": [{"accept": 1}]}}`)}},
		{"or conditionals", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"or": [{"reject": 1}, {"accept": 1}]}}`)}},
		{"authenticated_user", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"or": [{"authenticated_user": 1}]}}`)}},
		{"domain", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"or": [{"domain": "example.com"}]}}`)}},
		{"email", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"or": [{"email": "u2@example.com"}]}}`)}},
		{"groups", u2, &config.Policy{Policy: mustParsePPL(t, `{"allow": {"or": [{"groups": {"has": "g2"}}]}}`)}},
	} {
		assert.True(t, portal.CheckRouteAccess(tc.user, tc.route, nil), "%s: should grant access for %v to %v",
			tc.name, tc.user, tc.route)
	}
}

func mustParsePPL(t testing.TB, raw string) *config.PPLPolicy {
	ppl, err := parser.New().ParseJSON(strings.NewReader(raw))
	require.NoError(t, err)
	return &config.PPLPolicy{Policy: ppl}
}

func TestCheckRouteAccessCEL(t *testing.T) {
	t.Parallel()

	compiler, err := engine.NewCompiler()
	require.NoError(t, err)
	who := &session.Session{Id: "s", UserId: "u"}
	account := &user.User{Id: "u", Email: "alice@example.com"}
	alice := facts(t, "s", who, account, directoryUser(t, "u", "eng"))
	stranger := facts(t, "s", who, account)
	anonymous := facts(t, "")

	for _, tc := range []struct {
		policy                     string
		alice, stranger, anonymous bool
	}{
		{`allow: "true"`, true, true, true},
		{`allow: user.authenticated`, true, true, false},
		{`allow: user.domain == "example.com"`, true, true, false},
		{`allow: user.domain == "other.com"`, false, false, false},
		{`allow: '"eng" in user.groups.ids && device.approved'`, true, false, false},
		{`allow: '"ops" in user.groups.ids && device.approved'`, false, false, false},
		{`allow: http.path == "/x" && user.authenticated`, true, true, false},
		{`allow: http.path == "/x"`, true, true, false},
		{`{allow: user.authenticated, deny: user.email == "alice@example.com"}`, false, false, false},
		{`{allow: user.authenticated, deny: http.method == "POST"}`, true, true, false},
		{`{allow: user.authenticated, deny: 'user.claim("none")[0] == "x"'}`, false, false, false},
	} {
		ppl, err := parser.ParseYAML(strings.NewReader(tc.policy))
		require.NoError(t, err)
		route := &config.Policy{Policy: &config.PPLPolicy{Policy: ppl}}
		assert.Equal(t, tc.alice, portal.CheckRouteAccess(portal.User{Facts: alice}, route, compiler), "alice: %s", tc.policy)
		assert.Equal(t, tc.stranger, portal.CheckRouteAccess(portal.User{Facts: stranger}, route, compiler), "stranger: %s", tc.policy)
		assert.Equal(t, tc.anonymous, portal.CheckRouteAccess(portal.User{Facts: anonymous}, route, compiler), "anonymous: %s", tc.policy)
	}
}

func directoryUser(t *testing.T, id string, groups ...any) proto.Message {
	fields, err := structpb.NewStruct(map[string]any{"group_ids": groups})
	require.NoError(t, err)
	return &databroker.Record{Type: directory.UserRecordType, Id: id, Data: protoutil.NewAny(fields)}
}

func facts(t *testing.T, sessionID string, records ...proto.Message) *engine.Facts {
	return portal.NewFacts(storage.WithQuerier(t.Context(), storage.NewStaticQuerier(records...)), sessionID)
}

func TestUnknownUserHidesRoute(t *testing.T) {
	t.Parallel()

	compiler, err := engine.NewCompiler()
	require.NoError(t, err)
	route := func(sources ...string) *config.Policy {
		p := &config.Policy{AllowPublicUnauthenticatedAccess: true}
		for _, src := range sources {
			p.SubPolicies = append(p.SubPolicies, config.SubPolicy{SourcePPL: src})
		}
		return p
	}
	anonymous := portal.User{Facts: facts(t, "")}
	assert.False(t, portal.CheckRouteAccess(anonymous, route(`deny: '!("admins" in user.groups.ids)'`), compiler))
	assert.False(t, portal.CheckRouteAccess(anonymous, route(`deny: ! device.approved`), compiler), "the policy cannot be read")

	// the user record cannot be found
	noRecord := portal.User{SessionID: "s", UserID: "u", Facts: facts(t, "s", &session.Session{Id: "s", UserId: "u"})}
	p := &config.Policy{SubPolicies: []config.SubPolicy{{SourcePPL: `allow: user.domain != "evil.com"`}}}
	assert.False(t, portal.CheckRouteAccess(noRecord, p, compiler))
}
