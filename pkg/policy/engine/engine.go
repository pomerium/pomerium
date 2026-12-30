package engine

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"

	"github.com/pomerium/pomerium/pkg/policy/parser"
)

// A Source is a parsed policy and where it is attached.
type Source struct {
	Name string
	*parser.Policy
}

// A Policy is every rule that applies to a route. It is a *PPL or a *CEL: a route
// uses one language, and each language has its own evaluator. It is safe for
// concurrent use.
type Policy interface {
	Evaluate(f *Facts) *Decision

	// explain lists the rules, with their results unless f is nil
	explain(f *Facts) []RuleExplanation
}

// A Compiler compiles policies. Creating one is expensive and compiling is safe
// for concurrent use.
type Compiler struct {
	env         *cel.Env
	sources     map[string]*DataSource
	expressions sync.Map // *expression by text; routes often share a policy
}

// NewCompiler creates a Compiler for a set of data sources.
func NewCompiler(sources ...DataSource) (*Compiler, error) {
	c := &Compiler{sources: map[string]*DataSource{}}
	for _, src := range sources {
		if !dataSourceNameRE.MatchString(src.Name) || slices.Contains(celKeywords, src.Name) {
			return nil, fmt.Errorf("invalid data source name %q", src.Name)
		}
		if _, ok := c.sources[src.Name]; ok {
			return nil, fmt.Errorf("duplicate data source %q", src.Name)
		}
		for field, typ := range src.Schema {
			if !fieldNameRE.MatchString(field) || slices.Contains(celKeywords, field) {
				return nil, fmt.Errorf("data source %q: %q cannot be a field name in CEL", src.Name, field)
			}
			if _, ok := fieldTypes[typ]; !ok {
				return nil, fmt.Errorf("data source %q: field %q has unknown type %q", src.Name, field, typ)
			}
		}
		c.sources[src.Name] = &src
	}
	var err error
	c.env, err = newEnv(c.sources)
	return c, err
}

// Compile compiles the policies of a route. It reports every rule that does not
// compile.
func (c *Compiler) Compile(sources ...Source) (Policy, error) {
	if err := CheckLanguage(sources...); err != nil {
		return nil, err
	}
	if slices.ContainsFunc(sources, func(s Source) bool { return s.HasCEL() }) {
		return c.compileCEL(sources)
	}
	return compilePPL(sources)
}

// CheckLanguage reports an error if some of the policies are PPL and some CEL.
func CheckLanguage(sources ...Source) error {
	var ppl, cel []string
	for _, s := range sources {
		if s.HasPPL() {
			ppl = append(ppl, s.Name)
		}
		if s.HasCEL() {
			cel = append(cel, s.Name)
		}
	}
	if len(ppl) == 0 || len(cel) == 0 {
		return nil
	}
	return fmt.Errorf("a route uses PPL or CEL, not both; PPL: %s; CEL: %s; rewrite the PPL in CEL, or attach the policies to different routes",
		strings.Join(ppl, ", "), strings.Join(cel, ", "))
}

// compileRules calls compile for every rule and joins the errors.
func compileRules(s Source, compile func(*parser.Rule) error) error {
	var errs error
	for i := range s.Rules {
		if err := compile(&s.Rules[i]); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s: rule %d (%s): %w", s.Name, i+1, s.Rules[i].Action, err))
		}
	}
	return errs
}

// A value is the result of a rule. An unknown value never grants access and never
// clears a deny rule.
type value uint8

const (
	unknown value = iota
	no
	yes
)

func (v value) String() string { return [...]string{"unknown", "no", "yes"}[v] }

func boolValue(b bool) value {
	if b {
		return yes
	}
	return no
}
