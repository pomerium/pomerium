package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

func TestPolicy_ToPPL(t *testing.T) {
	compiler, err := engine.NewCompiler()
	require.NoError(t, err)
	compiled, err := compiler.Compile(engine.Source{Name: "route", Policy: (&Policy{
		AllowPublicUnauthenticatedAccess: true,
		CORSAllowPreflight:               true,
		AllowAnyAuthenticatedUser:        true,
		AllowedDomains:                   []string{"a.example.com", "b.example.com"},
		AllowedUsers:                     []string{"user1", "user2"},
		AllowedIDPClaims: map[string][]any{
			"family_name": {"Smith", "Jones"},
		},
		SubPolicies: []SubPolicy{
			{
				AllowedDomains: []string{"c.example.com", "d.example.com"},
				AllowedUsers:   []string{"user3", "user4"},
				AllowedIDPClaims: map[string][]any{
					"given_name": {"John"},
				},
			},
			{
				AllowedDomains: []string{"e.example.com"},
				AllowedUsers:   []string{"user5"},
				AllowedIDPClaims: map[string][]any{
					"timezone": {"EST"},
				},
			},
		},
		Policy: &PPLPolicy{
			Policy: &parser.Policy{
				Rules: []parser.Rule{{
					Action: parser.ActionAllow,
					Or: []parser.Criterion{{
						Name: "user",
						Data: parser.Object{
							"is": parser.String("user6"),
						},
					}},
				}},
			},
		},
	}).ToPPL()})
	require.NoError(t, err)
	assert.Equal(t, `Refused if any of these is true or cannot be checked:
  (none)
Otherwise, allowed if any one of these is true:
  route: or: {"accept":true}, {"cors_preflight":true}, {"authenticated_user":true}, {"domain":{"is":"a.example.com"}}, {"domain":{"is":"b.example.com"}}, {"domain":{"is":"c.example.com"}}, {"domain":{"is":"d.example.com"}}, {"domain":{"is":"e.example.com"}}, {"claim/family_name":"Smith"}, {"claim/family_name":"Jones"}, {"claim/given_name":"John"}, {"claim/timezone":"EST"}, {"user":{"is":"user1"}}, {"email":{"is":"user1"}}, {"user":{"is":"user2"}}, {"email":{"is":"user2"}}, {"user":{"is":"user3"}}, {"email":{"is":"user3"}}, {"user":{"is":"user4"}}, {"email":{"is":"user4"}}, {"user":{"is":"user5"}}, {"email":{"is":"user5"}}
  route: or: {"user":{"is":"user6"}}
Each of the 2 allow rules is enough by itself.
`, engine.Describe(compiled))
}
