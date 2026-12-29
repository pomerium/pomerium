package criteria

import (
	"net/mail"
	"strings"

	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	"github.com/open-policy-agent/opa/types"

	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/policy/rules"
)

// EmailDomainFunction is a rego function that returns the domain of an email address.
//
// Generated policies no longer use it: they use the get_email_domain rego rule so that they also work
// in older versions of Pomerium. It is only kept so that rego which was already generated and distributed
// by Zero or Console with calls to pomerium.email_domain continues to compile.
var EmailDomainFunction = rego.Function1(&rego.Function{
	Name: "pomerium.email_domain",
	Decl: types.NewFunction(types.Args(types.S), types.S),
}, func(_ rego.BuiltinContext, op *ast.Term) (*ast.Term, error) {
	s, ok := op.Value.(ast.String)
	if !ok {
		return nil, nil // only strings
	}
	if strings.Contains(string(s), "<") {
		return nil, nil // only plain email addresses are supported
	}

	addr, err := mail.ParseAddress(string(s))
	if err != nil {
		return nil, nil // invalid email address
	}

	i := strings.LastIndexByte(addr.Address, '@')
	if i < 0 {
		return nil, nil // invalid email address
	}
	return ast.StringTerm(addr.Address[i+1:]), nil
})

var domainBody = ast.Body{
	ast.MustParseExpr(`
		session := get_session(input.session.id)
	`),
	ast.MustParseExpr(`
		user := get_user(session)
	`),
	ast.MustParseExpr(`
		directory_user := get_directory_user(session)
	`),
	ast.MustParseExpr(`
		domain := get_email_domain(get_user_email(session, user, directory_user))
	`),
}

type domainCriterion struct {
	g *Generator
}

func (domainCriterion) DataType() CriterionDataType {
	return CriterionDataTypeStringMatcher
}

func (domainCriterion) Name() string {
	return "domain"
}

func (c domainCriterion) GenerateRule(_ string, data parser.Value) (*ast.Rule, []*ast.Rule, error) {
	var body ast.Body
	body = append(body, domainBody...)

	err := matchString(&body, ast.VarTerm("domain"), data)
	if err != nil {
		return nil, nil, err
	}

	rule := NewCriterionSessionRule(c.g, c.Name(),
		ReasonDomainOK, ReasonDomainUnauthorized,
		body)

	return rule, []*ast.Rule{
		rules.GetSession(),
		rules.GetUser(),
		rules.GetUserEmail(),
		rules.GetDirectoryUser(),
		rules.GetEmailDomain(),
	}, nil
}

// Domain returns a Criterion on a user's email address domain.
func Domain(generator *Generator) Criterion {
	return domainCriterion{g: generator}
}

func init() {
	Register(Domain)
}
