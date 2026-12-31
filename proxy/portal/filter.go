package portal

import (
	"slices"
	"strings"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

// User is the computed user information needed for access decisions.
type User struct {
	SessionID string
	UserID    string
	Email     string
	Groups    []string

	// Facts are what CEL policies read.
	Facts *engine.Facts
}

// CheckRouteAccess checks if the user has access to the route.
func CheckRouteAccess(user User, route *config.Policy, compiler *engine.Compiler) bool {
	if route.HasCEL() {
		compiled, err := route.Compile(compiler, false)
		if err != nil {
			return false
		}
		cel, ok := compiled.Route.(*engine.CEL)
		return ok && cel.MayAllow(user.Facts)
	}

	ppls := []*parser.Policy{route.ToPPL()}
	for _, sp := range route.SubPolicies {
		if sp.SourcePPL == "" {
			continue
		}

		ppl, err := parser.New().ParseYAML(strings.NewReader(sp.SourcePPL))
		if err != nil {
			// a policy that cannot be read could deny
			return false
		}
		ppls = append(ppls, ppl)
	}
	return slices.ContainsFunc(ppls, func(ppl *parser.Policy) bool { return checkPPLAccess(user, ppl) })
}

func checkPPLAccess(user User, ppl *parser.Policy) bool {
	for _, r := range ppl.Rules {
		// ignore deny rules
		if r.Action != parser.ActionAllow {
			continue
		}

		// ignore complex rules
		if len(r.Nor) > 0 || len(r.Not) > 0 || len(r.And) > 1 {
			continue
		}

		cs := append(append([]parser.Criterion{}, r.Or...), r.And...)
		for _, c := range cs {
			ok := checkPPLCriterionAccess(user, c)
			if ok {
				return true
			}
		}
	}

	return false
}

func checkPPLCriterionAccess(user User, criterion parser.Criterion) bool {
	switch criterion.Name {
	case "accept":
		return true
	}

	// require a session
	if user.SessionID == "" {
		return false
	}

	switch criterion.Name {
	case "authenticated_user":
		return true
	}

	// require a user
	if user.UserID == "" {
		return false
	}

	switch criterion.Name {
	case "domain":
		parts := strings.SplitN(user.Email, "@", 2)
		return len(parts) == 2 && matchString(parts[1], criterion.Data)
	case "email":
		return matchString(user.Email, criterion.Data)
	case "groups":
		return matchStringList(user.Groups, criterion.Data)
	case "user":
		return matchString(user.UserID, criterion.Data)
	}

	return false
}
