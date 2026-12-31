package engine

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	celparser "cel.dev/cel-go/parser"

	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

// An Explanation says why a request was allowed or refused.
type Explanation struct {
	Outcome string
	Rules   []RuleExplanation
}

// A RuleExplanation is one rule of the effective policy and its result.
type RuleExplanation struct {
	Source     string
	Action     parser.Action
	Text       string
	Result     string // "yes", "no" or "unknown"
	Conditions []Condition
	Notes      []string
}

// A Condition is one part of a rule.
type Condition struct {
	Text   string
	Result string
	Why    string
}

// Explain evaluates the policy and reports every rule, with deny rules first
// because they apply to every grant. It costs more than Evaluate.
func Explain(p Policy, f *Facts) *Explanation {
	out := &Explanation{Outcome: outcomeText(p.Evaluate(f)), Rules: p.explain(f)}
	slices.SortStableFunc(out.Rules, func(a, b RuleExplanation) int {
		return -cmp.Compare(a.Action, b.Action)
	})
	return out
}

func unchecked(r Result) bool {
	return len(r.Errors) > 0 || r.Reasons.Has(criteria.ReasonDataUnavailable)
}

func outcomeText(d *Decision) string {
	switch d.Answer() {
	case AnswerCertificate:
		return "refused: no valid client certificate"
	case AnswerSignIn:
		return "sign-in needed"
	case AnswerDevice:
		return "device registration needed"
	case AnswerGrant:
		return "allowed"
	case AnswerApproval:
		return "approval needed"
	case AnswerDenied:
		switch {
		case d.Deny.Reasons.Has(criteria.ReasonDeviceUnauthorized):
			return "refused: the device is not approved"
		case unchecked(d.Deny):
			return "refused: a deny rule could not be checked"
		}
		return "refused by a deny rule"
	}
	switch {
	case d.Allow.Reasons.Has(criteria.ReasonDeviceUnauthorized):
		return "refused: the device is not approved"
	case unchecked(d.Allow):
		return "refused: an allow rule could not be checked"
	}
	return "refused: no allow rule matched"
}

func (p *PPL) explain(f *Facts) []RuleExplanation {
	var out []RuleExplanation
	for _, s := range p.sources {
		for _, r := range s.rules {
			e := RuleExplanation{Source: s.name, Action: r.action}
			var parts []string
			var outcomes []outcome
			for _, b := range r.blocks {
				parts = append(parts, b.name+": "+strings.Join(b.names, ", "))
				if f == nil {
					continue
				}
				each := b.each(f)
				outcomes = append(outcomes, b.merge(each))
				for i, o := range each {
					e.Conditions = append(e.Conditions, Condition{
						Text: b.name + ": " + b.names[i], Result: o.value.String(), Why: strings.Join(criteria.NewReasons(o.reasons...).Strings(), ", "),
					})
				}
			}
			e.Text, e.Result = strings.Join(parts, "; "), oneOf(outcomes).value.String()
			out = append(out, e)
		}
	}
	return out
}

func (p *CEL) explain(f *Facts) []RuleExplanation {
	var out []RuleExplanation
	if p.RequireClientCertificate {
		e := RuleExplanation{Source: "route", Action: parser.ActionDeny, Text: "no valid client certificate"}
		if f != nil {
			problem := f.certificateProblem()
			e.Result = boolValue(problem != "").String()
			e.Conditions = []Condition{{Text: e.Text, Result: e.Result, Why: string(problem)}}
		}
		out = append(out, e)
	}
	for _, s := range p.sources {
		for _, r := range s.rules {
			e := RuleExplanation{Source: s.name, Action: r.action, Text: r.text}
			if f != nil {
				v := r.evaluate(f, r.action)
				e.Result, e.Notes, e.Conditions = v.value.String(), v.notes, r.conditions(f)
			}
			out = append(out, e)
		}
	}
	return out
}

// conditions evaluates each operand of the expression's && and || operators.
func (x *expression) conditions(f *Facts) []Condition {
	program, err := x.explained()
	if err != nil {
		return nil
	}
	gaps := x.gaps(f, x.refs)
	_, details, _ := x.run(f, program, gaps)
	if details == nil {
		return nil
	}
	var out []Condition
	native := x.ast.NativeRep()
	var walk func(e ast.Expr)
	walk = func(e ast.Expr) {
		if e.Kind() == ast.CallKind {
			switch call := e.AsCall(); call.FunctionName() {
			case operators.LogicalAnd, operators.LogicalOr:
				for _, arg := range call.Args() {
					walk(arg)
				}
				return
			}
		}
		text, err := celparser.Unparse(e, native.SourceInfo())
		if err != nil {
			return
		}
		c := Condition{Text: text, Result: "not evaluated"}
		if v, ok := details.State().Value(e.ID()); ok {
			switch v := v.(type) {
			case *types.Unknown:
				c.Result = unknown.String()
				for _, g := range gaps {
					if c.Why == "" && mentions(v, g.name) {
						c.Why = g.note
					}
				}
			case *types.Err:
				c.Result, c.Why = unknown.String(), v.String()
			case types.Bool:
				c.Result = boolValue(bool(v)).String()
			}
		}
		if c.Why == "" {
			c.Why = x.absent(f, e)
		}
		out = append(out, c)
	}
	walk(native.Expr())
	return out
}

// absent says why a data source used by e has no record.
func (x *expression) absent(f *Facts, e ast.Expr) string {
	for _, sel := range ast.MatchDescendants(ast.NavigateExpr(x.ast.NativeRep(), e), ast.KindMatcher(ast.SelectKind)) {
		s := sel.AsSelect()
		if s.Operand().Kind() != ast.IdentKind || s.Operand().AsIdent() != "data" {
			continue
		}
		if j := f.data(x.sources[s.FieldName()]); j.status == StatusMissing || j.status == StatusExpired {
			return fmt.Sprintf("data.%s: %s", s.FieldName(), j.status)
		}
	}
	return ""
}

// String formats the explanation for a person.
func (e *Explanation) String() string {
	var b strings.Builder
	fmt.Fprintln(&b, e.Outcome)
	for _, r := range e.Rules {
		fmt.Fprintf(&b, "\n%s (%s): %s\n", r.Action, r.Source, r.Result)
		for _, note := range r.Notes {
			if slices.ContainsFunc(r.Conditions, func(c Condition) bool { return c.Why != "" && strings.Contains(note, c.Why) }) {
				continue
			}
			fmt.Fprintf(&b, "  %s\n", note)
		}
		for _, c := range r.Conditions {
			fmt.Fprintf(&b, "  %-7s  %s", c.Result, c.Text)
			if c.Why != "" {
				fmt.Fprintf(&b, "  [%s]", c.Why)
			}
			fmt.Fprintln(&b)
		}
	}
	return b.String()
}

// Describe lists the rules of the policy and warns about its shape.
func Describe(p Policy) string {
	var b strings.Builder
	list := func(action parser.Action) (n int) {
		for _, r := range p.explain(nil) {
			if r.Action == action {
				n++
				fmt.Fprintf(&b, "  %s: %s\n", r.Source, strings.Join(strings.Fields(r.Text), " "))
			}
		}
		return n
	}
	b.WriteString("Refused if any of these is true or cannot be checked:\n")
	if list(parser.ActionDeny) == 0 {
		b.WriteString("  (none)\n")
	}
	b.WriteString("Otherwise, allowed if any one of these is true:\n")
	switch n := list(parser.ActionAllow); {
	case n == 0:
		b.WriteString("  (none) Nothing can be allowed: this policy only denies.\n")
	case n > 1:
		fmt.Fprintf(&b, "Each of the %d allow rules is enough by itself.\n", n)
	}
	return b.String()
}
