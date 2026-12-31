package engine

import (
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

// PPL is the policy of a route that uses PPL. It gives the decisions and the
// reasons that OPA gave, except that a record which cannot be read is not the same
// as a record that does not exist.
type PPL struct {
	sources []pplSource
}

type pplSource struct {
	name  string
	rules []pplRule
}

type pplRule struct {
	action parser.Action
	blocks []*block
}

func compilePPL(sources []Source) (*PPL, error) {
	out := new(PPL)
	var errs error
	for _, s := range sources {
		src := pplSource{name: s.Name}
		errs = errors.Join(errs, compileRules(s, func(r *parser.Rule) error {
			blocks, err := compileBlocks(r)
			if len(blocks) > 0 {
				src.rules = append(src.rules, pplRule{r.Action, blocks})
			}
			return err
		}))
		out.sources = append(out.sources, src)
	}
	return out, errs
}

// Evaluate merges the results of the policies. One matching allow is enough, and
// one matching deny refuses.
func (p *PPL) Evaluate(f *Facts) *Decision {
	d := new(Decision)
	var allows, denies []outcome
	for _, s := range p.sources {
		allow, deny := s.evaluate(f)
		allows, denies = append(allows, allow), append(denies, deny)
		d.Policies = append(d.Policies, PolicyResult{Allow: allow.value == yes, Deny: deny.value != no})
	}
	allow, deny := mergePolicies(allows, oneOf), mergePolicies(denies, oneOfDenies)
	d.Allow = Result{Value: allow.value == yes, Reasons: criteria.NewReasons(allow.reasons...), DeviceType: allow.deviceType}
	d.Deny = Result{Value: deny.value != no, Reasons: criteria.NewReasons(deny.reasons...), DeviceType: deny.deviceType}
	return d
}

func (s *pplSource) evaluate(f *Facts) (allow, deny outcome) {
	var allows, denies []outcome
	for _, r := range s.rules {
		for _, b := range r.blocks {
			if r.action == parser.ActionAllow {
				allows = append(allows, b.evaluate(f))
			} else {
				denies = append(denies, b.evaluate(f))
			}
		}
	}
	return oneOf(allows), oneOfDenies(denies)
}

func mergePolicies(policies []outcome, merge func([]outcome) outcome) outcome {
	out := merge(policies)
	for _, o := range policies {
		if o.value == out.value && o.deviceType != "" {
			out.deviceType = o.deviceType // the last policy decides
		}
	}
	return out
}

// An outcome is the result of a criterion, a group of criteria, or a policy.
type outcome struct {
	value      value
	reasons    []criteria.Reason
	deviceType string // the kind of device to register, if a criterion asks for one
}

func result(ok bool, pass, fail criteria.Reason) outcome {
	if ok {
		return outcome{value: yes, reasons: []criteria.Reason{pass}}
	}
	return outcome{value: no, reasons: []criteria.Reason{fail}}
}

func unavailable() outcome {
	return outcome{value: unknown, reasons: []criteria.Reason{criteria.ReasonDataUnavailable}}
}

func (o outcome) invert() outcome {
	switch o.value {
	case yes:
		o.value = no
	case no:
		o.value = yes
	}
	return o
}

// all is yes when every outcome is yes. One no decides it, whatever is unknown.
func all(outcomes []outcome) outcome {
	switch {
	case has(outcomes, no):
		return union(outcomes, no, no)
	case has(outcomes, unknown):
		return union(outcomes, unknown, unknown)
	default:
		return union(outcomes, yes, yes)
	}
}

// oneOf is yes when any outcome is yes, whatever is unknown.
func oneOf(outcomes []outcome) outcome {
	switch {
	case has(outcomes, yes):
		return union(outcomes, yes, yes)
	case has(outcomes, unknown):
		return union(outcomes, unknown, unknown, no)
	default:
		return union(outcomes, no, no)
	}
}

// oneOfDenies is oneOf for a deny rule. An unknown one refuses whatever the client
// does next, so nothing else is worth asking for.
func oneOfDenies(outcomes []outcome) outcome {
	if has(outcomes, unknown) && !has(outcomes, yes) {
		return union(outcomes, unknown, unknown)
	}
	return oneOf(outcomes)
}

func has(outcomes []outcome, v value) bool {
	return slices.ContainsFunc(outcomes, func(o outcome) bool { return o.value == v })
}

// union keeps what the outcomes that decided the value say.
func union(outcomes []outcome, v value, from ...value) outcome {
	out := outcome{value: v}
	for _, o := range outcomes {
		if !slices.Contains(from, o.value) {
			continue
		}
		for _, r := range o.reasons {
			if !slices.Contains(out.reasons, r) {
				out.reasons = append(out.reasons, r)
			}
		}
		out.deviceType = max(out.deviceType, o.deviceType)
	}
	return out
}

// A criterion is a compiled PPL criterion.
type criterion func(*Facts) outcome

type compileCriterion func(subPath string, data parser.Value) (criterion, error)

// criteriaByName is the complete PPL vocabulary. PPL is frozen: new conditions
// are CEL variables.
var criteriaByName = map[string]compileCriterion{
	"accept":                      constant(yes, criteria.ReasonAccept),
	"reject":                      constant(no, criteria.ReasonReject),
	"authenticated_user":          compileAuthenticatedUser,
	"claim":                       compileClaim,
	"client_certificate":          compileClientCertificate,
	"cors_preflight":              compileCORSPreflight,
	"device":                      compileDevice,
	"domain":                      compileDomain,
	"email":                       compileEmail,
	"groups":                      compileGroups,
	"http_method":                 requestString(func(r *Request) string { return r.HTTP.Method }, criteria.ReasonHTTPMethodOK, criteria.ReasonHTTPMethodUnauthorized),
	"http_path":                   requestString(func(r *Request) string { return r.HTTP.Path }, criteria.ReasonHTTPPathOK, criteria.ReasonHTTPPathUnauthorized),
	"invalid_client_certificate":  compileInvalidClientCertificate,
	"mcp_tool":                    compileMCPTool,
	"source_ip":                   compileSourceIP,
	"ssh_access_request_approved": compileSSHAccessRequestApproved,
	"ssh_ca":                      compileSSHCA,
	"ssh_publickey":               compileSSHPublicKey,
	"ssh_username":                requestString(func(r *Request) string { return r.SSH.Username }, criteria.ReasonSSHUsernameOK, criteria.ReasonSSHUsernameUnauthorized),
	"ssh_username_matches_claim":  compileSSHUsernameMatchesClaim,
	"ssh_username_matches_email":  compileSSHUsernameMatchesEmail,
	"user":                        compileUser,

	"date":        compileDate,
	"day_of_week": compileDayOfWeek,
	"fleetdm":     compileFleetDM,
	"record":      compileRecord,
	"time_of_day": compileTimeOfDay,
}

// A block is one and/or/not/nor group of criteria.
type block struct {
	name     string
	invert   bool
	merge    func([]outcome) outcome
	names    []string
	criteria []criterion
}

func (b *block) evaluate(f *Facts) outcome { return b.merge(b.each(f)) }

// each returns the result of every criterion.
func (b *block) each(f *Facts) []outcome {
	outcomes := make([]outcome, len(b.criteria))
	for i, c := range b.criteria {
		outcomes[i] = c(f)
		if b.invert {
			outcomes[i] = outcomes[i].invert()
		}
	}
	return outcomes
}

func compileBlocks(r *parser.Rule) ([]*block, error) {
	var blocks []*block
	either := oneOf
	if r.Action == parser.ActionDeny {
		either = oneOfDenies
	}
	for _, group := range []struct {
		block
		source []parser.Criterion
	}{
		{block{name: "and", merge: all}, r.And},
		{block{name: "or", merge: either}, r.Or},
		{block{name: "not", merge: all, invert: true}, r.Not},
		{block{name: "nor", merge: either, invert: true}, r.Nor},
	} {
		if len(group.source) == 0 {
			continue
		}
		b := group.block
		for _, c := range group.source {
			compile, ok := criteriaByName[c.Name]
			if !ok {
				return nil, fmt.Errorf("unknown policy criterion: %s", c.Name)
			}
			compiled, err := compile(c.SubPath, c.Data)
			if err != nil {
				return nil, fmt.Errorf("criterion %s: %w", c.Name, err)
			}
			b.criteria = append(b.criteria, compiled)
			b.names = append(b.names, c.String())
		}
		blocks = append(blocks, &b)
	}
	return blocks, nil
}

// equals reports whether a JSON value equals a policy value. Numbers compare as
// decimals, so 1 equals 1.0 and a literal never rounds to another value.
func equals(v any, want parser.Value) bool {
	switch want := want.(type) {
	case parser.String:
		s, ok := v.(string)
		return ok && s == string(want)
	case parser.Boolean:
		b, ok := v.(bool)
		return ok && b == bool(want)
	case parser.Null, nil:
		return v == nil
	case parser.Number:
		n, ok := v.(float64)
		return ok && compareNumber(n, want) == 0
	case parser.Array:
		list, ok := v.([]any)
		return ok && slices.EqualFunc(list, want, equals)
	case parser.Object:
		m, ok := v.(map[string]any)
		return ok && maps.EqualFunc(m, want, equals)
	}
	return false
}

func compareNumber(n float64, want parser.Number) int {
	a, _ := new(big.Rat).SetString(strconv.FormatFloat(n, 'g', -1, 64))
	b, ok := new(big.Rat).SetString(string(want))
	if a == nil || !ok {
		return -1
	}
	return a.Cmp(b)
}

type match = func(any) bool

// every returns a check that passes if all of the checks pass.
func every[T any](checks []func(T) bool) func(T) bool {
	return func(v T) bool {
		for _, check := range checks {
			if !check(v) {
				return false
			}
		}
		return true
	}
}

// compileTextMatcher is compileStringMatcher for a fact that is always a
// string, so comparing it with another type is a mistake in the policy.
func compileTextMatcher(data parser.Value) (match, error) {
	isText := func(v parser.Value) bool { _, ok := v.(parser.String); return ok }
	obj, ok := data.(parser.Object)
	if !ok {
		obj = parser.Object{"is": data}
	}
	for _, op := range slices.Sorted(maps.Keys(obj)) {
		list, _ := obj[op].(parser.Array)
		// OPA rejected a list only if none of it could match
		if op == "is" && !isText(obj[op]) || (op == "in" || op == "not_in") && len(list) > 0 && !slices.ContainsFunc(list, isText) {
			return nil, fmt.Errorf("expected text, got: %v", obj[op])
		}
	}
	return compileStringMatcher(data)
}

func compileStringMatcher(data parser.Value) (match, error) {
	obj, ok := data.(parser.Object)
	if !ok {
		return func(v any) bool { return equals(v, data) }, nil
	}
	var ms []match
	for _, op := range slices.Sorted(maps.Keys(obj)) {
		want := obj[op]
		var text func(s, arg string) bool
		switch op {
		case "is":
			ms = append(ms, func(v any) bool { return equals(v, want) })
			continue
		case "not":
			ms = append(ms, func(v any) bool { return !equals(v, want) })
			continue
		case "in", "not_in":
			list, ok := want.(parser.Array)
			if !ok {
				return nil, fmt.Errorf("%s matcher requires an array of strings", op)
			}
			in := member(list)
			ms = append(ms, func(v any) bool { return in(v) == (op == "in") })
			continue
		case "contains":
			text = strings.Contains
		case "starts_with":
			text = strings.HasPrefix
		case "ends_with":
			text = strings.HasSuffix
		default:
			return nil, fmt.Errorf("unknown string matcher operator: %s", op)
		}
		arg, ok := want.(parser.String)
		if !ok {
			return nil, fmt.Errorf("%s matcher requires a string", op)
		}
		ms = append(ms, func(v any) bool {
			s, ok := v.(string)
			return ok && text(s, string(arg))
		})
	}
	return every(ms), nil
}

func member(list parser.Array) match {
	texts := make(map[string]struct{}, len(list))
	var others parser.Array
	for _, x := range list {
		if s, ok := x.(parser.String); ok {
			texts[string(s)] = struct{}{}
		} else {
			others = append(others, x)
		}
	}
	return func(v any) bool {
		if s, ok := v.(string); ok {
			_, found := texts[s]
			return found
		}
		return slices.ContainsFunc(others, func(x parser.Value) bool { return equals(v, x) })
	}
}

// compileListMatcher matches a JSON array, or the values of a JSON object. Any
// other value has no members.
func compileListMatcher(data parser.Value) (match, error) {
	obj, ok := data.(parser.Object)
	if !ok {
		obj = parser.Object{"has": data}
	}
	contains := func(v any, want parser.Value) bool {
		return slices.ContainsFunc(elements(v), func(x any) bool { return equals(x, want) })
	}
	var ms []match
	for _, op := range slices.Sorted(maps.Keys(obj)) {
		want := obj[op]
		switch op {
		case "has":
			ms = append(ms, func(v any) bool { return contains(v, want) })
		case "is":
			ms = append(ms, func(v any) bool { return len(elements(v)) == 1 && contains(v, want) })
		case "exclude":
			ms = append(ms, func(v any) bool { return !contains(v, want) })
		default:
			return nil, fmt.Errorf("unknown string list matcher operator: %s", op)
		}
	}
	return every(ms), nil
}

func elements(v any) []any {
	switch v := v.(type) {
	case []any:
		return v
	case map[string]any:
		return slices.Collect(maps.Values(v))
	}
	return nil
}
