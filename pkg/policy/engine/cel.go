package engine

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"

	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/webauthnutil"
)

// An expression is a compiled CEL expression.
type expression struct {
	text    string
	ast     *cel.Ast
	program cel.Program
	sources map[string]*DataSource
	refs    []string // the facts the expression reads, for example "user.email"
	groups  []string // string literals compared with user.groups.ids

	explained func() (cel.Program, error) // evaluates and records every operand
}

func compileExpression(env *cel.Env, sources map[string]*DataSource, src string) (*expression, error) {
	parsed, issues := env.Parse(src)
	if issues.Err() != nil {
		return nil, issues.Err()
	}
	if err := checkGroups(src, parsed); err != nil {
		return nil, err
	}
	checked, issues := env.Check(parsed)
	if issues.Err() != nil {
		return nil, issues.Err()
	}
	if t := checked.OutputType(); !t.IsExactType(types.BoolType) {
		return nil, fmt.Errorf("the expression must be true or false, but it is %s; compare it with a value", t)
	}
	x := &expression{text: src, ast: checked, sources: sources}
	if err := x.inspect(); err != nil {
		return nil, err
	}
	program := func(opts ...cel.EvalOption) (cel.Program, error) {
		return env.Program(checked, cel.EvalOptions(opts...), cel.CostLimit(maxCost), cel.InterruptCheckFrequency(interruptFrequency))
	}
	x.explained = sync.OnceValues(func() (cel.Program, error) {
		return program(cel.OptExhaustiveEval, cel.OptTrackState, cel.OptPartialEval)
	})
	var err error
	x.program, err = program(cel.OptOptimize, cel.OptPartialEval)
	return x, err
}

// inspect collects the facts the expression reads, so they are resolved before
// it runs, and the groups it compares with user.groups.ids.
func (x *expression) inspect() error {
	refs := map[string]bool{}
	var err error
	root := ast.NavigateAST(x.ast.NativeRep())
	for _, e := range ast.MatchDescendants(root, ast.AllMatcher()) {
		// a part of the context is used only by name, so that refs has every fact
		name, isPart := strings.CutPrefix(e.Type().TypeName(), typePrefix)
		if parent, ok := e.Parent(); isPart && (!ok || parent.Kind() != ast.SelectKind) {
			err = errors.Join(err, fmt.Errorf("%s is not a value; use one of its fields", name))
		}
	}
	ast.PostOrderVisit(root, ast.NewExprVisitor(func(e ast.Expr) {
		switch e.Kind() {
		case ast.SelectKind:
			name := contextName(e.AsSelect().Operand())
			_, isRoot := vocabulary[name]
			if field := name + "." + e.AsSelect().FieldName(); (isRoot || name == "data") && vocabulary[field] == nil {
				refs[field] = true
			}
		case ast.CallKind:
			call := e.AsCall()
			if call.FunctionName() == "@in" && contextName(call.Args()[1]) == "user.groups.ids" {
				if s, ok := literalString(call.Args()[0]); ok {
					x.groups = append(x.groups, s)
				}
			}
			if call.IsMemberFunction() && len(call.Args()) == 1 && x.ast.NativeRep().GetType(call.Target().ID()).IsExactType(types.TimestampType) {
				if tz, ok := literalString(call.Args()[0]); ok {
					// CEL would report an unknown time zone for every request
					if v, ok := (types.Timestamp{Time: time.Unix(0, 0)}).Receive(call.FunctionName(), "", []ref.Val{types.String(tz)}).(*types.Err); ok {
						err = errors.Join(err, v)
					}
				}
			}
		}
	}))
	for _, e := range ast.MatchDescendants(root, ast.KindMatcher(ast.ComprehensionKind)) {
		c := e.AsComprehension()
		for _, name := range []string{c.IterVar(), c.IterVar2(), c.AccuVar()} {
			if _, isRoot := vocabulary[name]; isRoot || name == "data" || name == "now" {
				err = errors.Join(err, fmt.Errorf("%s is part of the context; choose another name for the loop variable", name))
			}
		}
	}
	if len(ast.MatchDescendants(root, ast.KindMatcher(ast.StructKind))) > 0 {
		err = errors.Join(err, errors.New("an expression cannot create an object"))
	}
	for ref := range refs {
		x.refs = append(x.refs, ref)
	}
	slices.Sort(x.refs)
	return err
}

// contextName returns a name with dots, such as "user.groups.ids", or an empty
// string if the expression is something else.
func contextName(e ast.Expr) string {
	switch e.Kind() {
	case ast.IdentKind:
		return e.AsIdent()
	case ast.SelectKind:
		if name := contextName(e.AsSelect().Operand()); name != "" {
			return name + "." + e.AsSelect().FieldName()
		}
	}
	return ""
}

// checkGroups explains that user.groups has two lists. The type checker would
// only say that it is not a list.
func checkGroups(src string, parsed *cel.Ast) error {
	native := parsed.NativeRep()
	issues := common.NewErrors(common.NewTextSource(src))
	for _, e := range ast.MatchDescendants(ast.NavigateAST(native), ast.KindMatcher(ast.SelectKind)) {
		parent, ok := e.Parent()
		if strings.TrimPrefix(contextName(e), ".") == "user.groups" && (!ok || parent.Kind() != ast.SelectKind) {
			issues.ReportErrorAtID(e.ID(), native.SourceInfo().GetStartLocation(e.ID()), "user.groups is not a value; use user.groups.ids (recommended) or user.groups.names")
		}
	}
	if len(issues.GetErrors()) == 0 {
		return nil
	}
	return errors.New(issues.ToDisplayString())
}

func literalString(e ast.Expr) (string, bool) {
	if e.Kind() != ast.LiteralKind {
		return "", false
	}
	s, ok := e.AsLiteral().(types.String)
	return string(s), ok
}

// A gap is a fact that is not known for this request.
type gap struct {
	name   string // "user", "device", or for example "data.tor"
	reason criteria.Reason
	note   string
}

func (g gap) pattern() *cel.AttributePatternType {
	names := strings.Split(g.name, ".")
	pattern := cel.AttributePattern(names[0])
	for _, field := range names[1:] {
		pattern = pattern.QualString(field)
	}
	return pattern
}

// gaps resolves the facts in refs and returns those that are not known. A fact
// that is known to be absent is not a gap.
func (x *expression) gaps(f *Facts, refs []string) []gap {
	var gaps []gap
	for _, ref := range refs {
		g, known := f.gap(ref)
		if name, ok := strings.CutPrefix(ref, "data."); ok {
			g, known = f.dataGap(x.sources[name])
		}
		if !known && !slices.Contains(gaps, g) {
			gaps = append(gaps, g)
		}
	}
	return gaps
}

func (f *Facts) dataGap(src *DataSource) (g gap, known bool) {
	name := "data." + src.Name
	switch j := f.data(src); j.status {
	case StatusNeedsUser:
		return gap{name, criteria.ReasonUserUnauthenticated, "nobody is signed in yet"}, false
	case StatusUnavailable:
		why := cmp.Or(j.why, cause{criteria.ReasonDataUnavailable, "the source could not be read"})
		return gap{name, why.reason, why.note}, false
	}
	return gap{}, true
}

// gap says why a fact is not known.
func (f *Facts) gap(ref string) (g gap, known bool) {
	is := func(name string, reason criteria.Reason, note string) (gap, bool) {
		return gap{name, reason, note}, false
	}
	root, field, _ := strings.Cut(ref, ".")
	if root == "user" || root == "device" {
		switch who := f.identity(); {
		case who.status == StatusUnavailable:
			return is(root, criteria.ReasonDataUnavailable, "the session could not be read")
		case !f.signedIn():
			return is(root, criteria.ReasonUserUnauthenticated, "nobody is signed in yet")
		case who.userID == "":
			return is(root, criteria.ReasonUserUnauthorized, "the session names no user")
		}
	}
	const unreadable = "the user record could not be read"
	switch ref {
	case "device.registered", "device.approved", "device.id":
		switch d := f.device(webauthnutil.DefaultDeviceType); {
		case d.status == StatusUnavailable:
			return is(root, criteria.ReasonDataUnavailable, "the device record could not be read")
		case !d.registered():
			return is(root, criteria.ReasonDeviceUnauthenticated, "the device is not registered yet")
		case field == "approved" && !approved(f):
			return is(ref, criteria.ReasonDeviceUnauthorized, "nobody has approved the device yet")
		}
	case "user.email", "user.domain":
		email, status, why := f.knownEmail()
		_, _, domain := domainOf(email)
		switch {
		case status == StatusMissing && why == noUserRecord:
			return is(ref, criteria.ReasonUserUnauthorized, why)
		case status == StatusMissing:
			return is(ref, criteria.ReasonEmailUnauthorized, why)
		case status != StatusFound:
			return is(ref, criteria.ReasonDataUnavailable, why)
		case field == "domain" && domain != StatusFound:
			return is(ref, criteria.ReasonDomainUnauthorized, "the email address is ambiguous")
		}
	case "user.groups.ids", "user.groups.names":
		// an empty list would satisfy !("contractors" in user.groups.ids)
		_, status := f.groupIDs()
		if status != StatusFound && status != StatusUnavailable {
			return is(ref, criteria.ReasonUserUnauthorized, "the directory has no record of this user")
		}
		if field == "groups.names" && status == StatusFound {
			if _, status = f.groupNames(); status == StatusMissing {
				return is(ref, criteria.ReasonUserUnauthorized, "the directory does not name every group of this user")
			}
		}
		if status == StatusUnavailable {
			return is(ref, criteria.ReasonDataUnavailable, unreadable)
		}
	case "user.@claims":
		switch _, status := f.user(); status {
		case StatusFound:
		case StatusUnavailable:
			return is(ref, criteria.ReasonDataUnavailable, unreadable)
		default:
			return is(ref, criteria.ReasonUserUnauthorized, noUserRecord)
		}
	case "source.ip":
		if _, err := f.clientIP(); err != nil {
			return is(ref, criteria.ReasonDataUnavailable, "the client address is not known")
		}
	case "ssh.access_approved":
		if f.req.SSH.Username == "" {
			return is(ref, criteria.ReasonCELUnauthorized, "this is not an SSH connection")
		} else if !f.req.SSH.AccessRequestApproved {
			return is(ref, criteria.ReasonSSHAccessRequestRequired, "nobody has approved the connection yet")
		}
	}
	return gap{}, true
}

// An activation gives an expression the roots of the context. A root is the facts
// themselves, and its fields are read when an expression asks for them.
type activation struct{ *Facts }

func (a activation) ResolveName(name string) (any, bool) {
	if name == "now" {
		return a.req.Now, true
	}
	_, ok := vocabulary[name]
	return a.Facts, ok || name == "data"
}

func (activation) Parent() cel.Activation { return nil }

func (x *expression) run(f *Facts, program cel.Program, gaps []gap) (ref.Val, *cel.EvalDetails, error) {
	if len(gaps) == 0 {
		return program.ContextEval(f.ctx, activation{f})
	}
	patterns := make([]*cel.AttributePatternType, len(gaps))
	for i, g := range gaps {
		patterns[i] = g.pattern()
	}
	vars, err := cel.PartialVars(activation{f}, patterns...)
	if err != nil {
		return nil, nil, err
	}
	return program.ContextEval(f.ctx, vars)
}

// evaluate runs the expression for a rule. If the value depends on a fact that is
// not known, or the expression fails, it is unknown.
func (x *expression) evaluate(f *Facts, action parser.Action) verdict {
	gaps := x.gaps(f, x.refs)
	v, _, err := x.run(f, x.program, gaps)
	if err != nil {
		return verdict{value: unknown, reasons: []criteria.Reason{criteria.ReasonCELError}, notes: []string{failure(err)}}
	}
	if u, ok := v.(*types.Unknown); ok {
		out := verdict{value: unknown}
		for _, g := range gaps {
			if mentions(u, g.name) {
				out.notes = append(out.notes, strings.Replace(g.name, "@claims", "claim", 1)+": "+g.note)
				out.reasons = append(out.reasons, g.reason)
			}
		}
		// The client can supply part of what is missing, so ask for that first.
		// Access may still be refused afterwards.
		out.prompt = firstPrompt(out.reasons)
		return out
	}
	matches := bool(v.(types.Bool))
	out := verdict{value: boolValue(matches), reasons: []criteria.Reason{criteria.ReasonCELUnauthorized}}
	if matches {
		out.reasons[0] = criteria.ReasonCELOK
	}
	if matches == (action == parser.ActionDeny) && (slices.Contains(x.refs, "ssh.public_key") || slices.Contains(x.refs, "ssh.@key")) {
		// the client may have another key
		out.reasons = append(out.reasons, criteria.ReasonSSHPublickeyUnauthorized)
	}
	return out
}

// failure describes an error without its text, which can hold a claim or a field
// of a record. It is logged; an explanation has the text.
func failure(err error) string {
	if cancelled, ok := errors.AsType[interpreter.EvalCancelledError](err); ok && cancelled.Cause == interpreter.CostLimitExceeded {
		return "the expression reached its cost limit"
	}
	return "the expression failed"
}

func mentions(u *types.Unknown, name string) bool {
	for _, id := range u.IDs() {
		trails, _ := u.GetAttributeTrails(id)
		for _, t := range trails {
			parts := []string{t.Variable()}
			for _, q := range t.QualifierPath() {
				parts = append(parts, fmt.Sprint(q))
			}
			if s := strings.Join(parts, "."); s == name || strings.HasPrefix(s, name+".") {
				return true
			}
		}
	}
	return false
}
