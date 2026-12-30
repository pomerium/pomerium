// Package policy contains an implementation of the Pomerium Policy Language.
package policy

import (
	"io"
	"slices"

	"github.com/open-policy-agent/opa/format"

	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/generator"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

// re-exported types
type (
	// A Criterion generates rego rules based on data.
	Criterion = generator.Criterion
	// A CriterionConstructor is a function which returns a Criterion for a Generator.
	CriterionConstructor = generator.CriterionConstructor
)

// DenyScript is sent beside a policy that uses CEL. A proxy that only runs Rego
// refuses the route instead of dropping the rule.
const DenyScript = "package pomerium.policy\ndeny := true\n"

// GenerateRegoFromReader generates a rego script from raw Pomerium Policy Language.
func GenerateRegoFromReader(r io.Reader) (string, error) {
	ppl, err := parser.ParseYAML(r)
	if err != nil {
		return "", err
	}
	return GenerateRegoFromPolicy(ppl)
}

// GenerateRegoFromPolicy generates a rego script from a Pomerium Policy Language policy.
func GenerateRegoFromPolicy(p *parser.Policy) (string, error) {
	var gOpts []generator.Option
	for _, ctor := range criteria.All() {
		gOpts = append(gOpts, generator.WithCriterion(ctor))
	}
	g := generator.New(gOpts...)

	mod, err := g.Generate(p)
	if err != nil {
		return "", err
	}

	bs, err := format.Ast(mod)
	if err != nil {
		return "", err
	}

	return string(bs), err
}

// CanGenerateRego reports whether a script can be generated from the policy.
// Some criteria have a script only in other products, and CEL has none.
func CanGenerateRego(p *parser.Policy) bool {
	if p.HasCEL() {
		return false
	}
	known := map[string]bool{}
	for _, ctor := range criteria.All() {
		known[ctor(generator.New()).Name()] = true
	}
	for _, r := range p.Rules {
		for _, c := range slices.Concat(r.And, r.Or, r.Not, r.Nor) {
			if !known[c.Name] {
				return false
			}
		}
	}
	return true
}
