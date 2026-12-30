package engine

import (
	"errors"
	"slices"
	"strings"

	"cel.dev/cel-go/common/types"

	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

// CEL is the policy of a route that uses CEL.
type CEL struct {
	// RequireClientCertificate refuses every request without a valid one.
	RequireClientCertificate bool

	sources []celSource
}

type celSource struct {
	name  string
	rules []celRule
}

type celRule struct {
	action parser.Action
	*expression
}

func (c *Compiler) compileCEL(sources []Source) (*CEL, error) {
	out := new(CEL)
	var errs error
	for _, s := range sources {
		src := celSource{name: s.Name}
		errs = errors.Join(errs, compileRules(s, func(r *parser.Rule) error {
			x, err := c.expression(r.CEL)
			src.rules = append(src.rules, celRule{r.Action, x})
			return err
		}))
		out.sources = append(out.sources, src)
	}
	return out, errs
}

// expression compiles an expression, or returns the one compiled before.
func (c *Compiler) expression(src string) (*expression, error) {
	if x, ok := c.expressions.Load(src); ok {
		return x.(*expression), nil
	}
	x, err := compileExpression(c.env, c.sources, src)
	if err == nil {
		c.expressions.Store(src, x)
	}
	return x, err
}

func (p *CEL) rules(yield func(*celRule) bool) {
	for _, s := range p.sources {
		for i := range s.rules {
			if !yield(&s.rules[i]) {
				return
			}
		}
	}
}

// Groups returns the group IDs that rules compare with user.groups.ids.
func (p *CEL) Groups() []string {
	var groups []string
	for r := range p.rules {
		groups = append(groups, r.groups...)
	}
	return groups
}

// ReadsGroups reports whether a rule reads the groups of the user.
func (p *CEL) ReadsGroups() bool {
	for r := range p.rules {
		if slices.Contains(r.refs, "user.groups.ids") || slices.Contains(r.refs, "user.groups.names") {
			return true
		}
	}
	return false
}

// A verdict is the result of a rule for one request. If something the client can
// do would settle an unknown value, prompt says what.
type verdict struct {
	value   value
	prompt  criteria.Reason
	reasons []criteria.Reason
	notes   []string // why the value is unknown
}

// prompts ask the client to sign in, to register its device or to get an SSH
// connection approved. The first comes first: a device and an approval need a
// user, and a colleague should not be asked before everything else is done.
var prompts = []criteria.Reason{
	criteria.ReasonUserUnauthenticated, criteria.ReasonDeviceUnauthenticated, criteria.ReasonSSHAccessRequestRequired,
}

func firstPrompt(reasons []criteria.Reason) criteria.Reason {
	for _, p := range prompts {
		if slices.Contains(reasons, p) {
			return p
		}
	}
	return ""
}

// Evaluate answers "does an allow rule match, and no deny rule?" Each rule is
// true, false or unknown, and so is the answer. Only true grants access. If the
// answer is unknown, the client is asked for what could make it true, and for
// nothing if it cannot become true.
func (p *CEL) Evaluate(f *Facts) *Decision {
	d := &Decision{Policies: make([]PolicyResult, len(p.sources))}
	if problem := f.certificateProblem(); p.RequireClientCertificate && problem != "" {
		d.Allow.Reasons = criteria.NewReasons()
		d.Deny = Result{Value: true, Reasons: criteria.NewReasons(problem)}
		for i := range d.Policies {
			d.Policies[i].Deny = true
		}
		return d
	}
	var allows, denies []verdict
	for i, s := range p.sources {
		for _, r := range s.rules {
			v := r.evaluate(f, r.action)
			if r.action == parser.ActionAllow {
				allows = append(allows, v)
				d.Policies[i].Allow = d.Policies[i].Allow || v.value == yes
			} else {
				denies = append(denies, v)
				d.Policies[i].Deny = d.Policies[i].Deny || refuses(v)
			}
		}
	}
	d.Allow, d.Deny = decide(allows, denies)
	return d
}

// refuses reports whether a deny rule refuses whatever the client does next.
func refuses(v verdict) bool { return v.value == yes || v.value == unknown && v.prompt == "" }

func decide(allows, denies []verdict) (allow, deny Result) {
	is := func(want value) func(verdict) bool {
		return func(v verdict) bool { return v.value == want }
	}
	pending := func(v verdict) bool { return v.prompt != "" }

	granted := slices.ContainsFunc(allows, is(yes))
	switch {
	case granted:
		allow = combine(true, allows, is(yes))
	case slices.ContainsFunc(allows, is(unknown)):
		allow = combine(false, allows, is(unknown))
	default:
		allow = combine(false, allows, is(no))
	}
	deny = combine(false, denies, is(no))

	switch {
	case slices.ContainsFunc(denies, is(yes)):
		return allow, combine(true, denies, is(yes))
	case !slices.ContainsFunc(allows, func(v verdict) bool { return v.value != no }):
		return allow, deny
	case slices.ContainsFunc(denies, refuses):
		return allow, combine(true, denies, refuses)
	case !granted && !slices.ContainsFunc(allows, pending):
		return allow, deny
	}

	// every rule that still matters is waiting for the client
	var waiting []criteria.Reason
	for _, v := range denies {
		waiting = append(waiting, v.prompt)
	}
	deny.Value = slices.ContainsFunc(denies, pending)
	if !granted {
		for _, v := range allows {
			waiting = append(waiting, v.prompt)
		}
	}
	if prompt := firstPrompt(waiting); prompt != "" {
		if !granted {
			allow = Result{Reasons: criteria.NewReasons(prompt)}
		}
		if deny.Value {
			deny.Reasons = criteria.NewReasons(prompt)
		}
	}
	return allow, deny
}

// combine returns a result with the reasons of the verdicts that decided it. A
// verdict that waits for the client has none: the client is not asked.
func combine(v bool, verdicts []verdict, decided func(verdict) bool) Result {
	out := Result{Value: v, Reasons: criteria.NewReasons()}
	for _, v := range verdicts {
		if decided(v) && v.prompt == "" {
			for _, r := range v.reasons {
				out.Reasons.Add(r)
			}
			out.Errors = append(out.Errors, v.notes...)
		}
	}
	return out
}

// MayAllow reports whether the policy could let this user in, for showing a list
// of routes. The future request is not known, so conditions on it do not hide a
// route. Conditions on a user who is not known do, because a name can be
// sensitive.
func (p *CEL) MayAllow(f *Facts) bool {
	allowed := false
	for r := range p.rules {
		v, onUser := r.foresee(f)
		switch {
		case r.action == parser.ActionDeny:
			if v == yes || v == unknown && onUser {
				return false
			}
		case v == yes || v == unknown && !onUser && f.signedIn():
			allowed = true
		}
	}
	return allowed
}

// foresee evaluates the expression with everything but the user unknown. It also
// reports whether the result depends on something about the user that is unknown.
func (x *expression) foresee(f *Facts) (v value, onUser bool) {
	gaps := []gap{{name: "now"}, {name: "data"}}
	for root := range vocabulary {
		if root != "user" && !strings.Contains(root, ".") {
			gaps = append(gaps, gap{name: root})
		}
	}
	onlyUser := slices.DeleteFunc(slices.Clone(x.refs), func(ref string) bool { return !strings.HasPrefix(ref, "user.") })
	gaps = append(gaps, x.gaps(f, onlyUser)...)
	out, _, err := x.run(f, x.program, gaps)
	if err != nil {
		return unknown, true
	}
	if u, ok := out.(*types.Unknown); ok {
		return unknown, mentions(u, "user")
	}
	return boolValue(bool(out.(types.Bool))), false
}
