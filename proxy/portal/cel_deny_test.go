package portal_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/proxy/portal"
)

func TestCELDenyHidesRoute(t *testing.T) {
	t.Parallel()

	compiler, err := engine.NewCompiler()
	require.NoError(t, err)

	bobFacts := facts(t, "s",
		&session.Session{Id: "s", UserId: "u"},
		&user.User{Id: "u", Email: "bob@example.com"},
		directoryUser(t, "u", "contractors"),
	)
	bob := portal.User{
		SessionID: "s",
		UserID:    "u",
		Email:     "bob@example.com",
		Groups:    []string{"contractors"},
		Facts:     bobFacts,
	}

	// the deny is in a second policy
	routeCrossPolicy := &config.Policy{
		AllowAnyAuthenticatedUser: true,
		SubPolicies: []config.SubPolicy{{
			ID:        "company-deny",
			SourcePPL: `deny: '"contractors" in user.groups.ids'`,
		}},
	}
	assert.False(t, portal.CheckRouteAccess(bob, routeCrossPolicy, compiler),
		"another policy denies")

	// the deny is in the same policy
	policy, err := parser.ParseYAML(strings.NewReader(`
- allow: user.domain == "example.com"
- deny: user.email == "bob@example.com"
`))
	require.NoError(t, err)
	assert.False(t, portal.CheckRouteAccess(bob, &config.Policy{Policy: &config.PPLPolicy{Policy: policy}}, compiler),
		"the same policy denies")

	// a route in two languages is not valid, so it is not shown
	assert.False(t, portal.CheckRouteAccess(bob, &config.Policy{SubPolicies: []config.SubPolicy{
		{SourcePPL: `allow: {and: [{domain: example.com}]}`}, {SourcePPL: `allow: user.authenticated`},
	}}, compiler))
}
