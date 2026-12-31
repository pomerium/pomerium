package engine

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // OPA had it too: a minimal image has no time zones, and a policy that names one must load

	"github.com/relvacode/iso8601"

	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

const recordTypeDataSource = "pomerium.io/ExternalDataSource"

func atTime(check func(now time.Time) bool, pass, fail criteria.Reason) criterion {
	return func(f *Facts) outcome { return result(check(f.req.Now), pass, fail) }
}

// bounds calls add for the "after" and "before" fields.
func bounds(data parser.Object, add func(after bool, value string) error) error {
	found := false
	for _, name := range []string{"after", "before"} {
		v, ok := data[name]
		if !ok {
			continue
		}
		found = true
		s, ok := v.(parser.String)
		if !ok {
			return fmt.Errorf("invalid '%s' type: %T", name, v)
		}
		if err := add(name == "after", string(s)); err != nil {
			return fmt.Errorf("invalid '%s' time: %w", name, err)
		}
	}
	if !found {
		return errors.New("expected 'after' and/or 'before' in data")
	}
	return nil
}

func compileDate(_ string, data parser.Value) (criterion, error) {
	obj, ok := data.(parser.Object)
	if !ok {
		return nil, fmt.Errorf("unsupported value type: %T", data)
	}
	var checks []func(time.Time) bool
	err := bounds(obj, func(after bool, s string) error {
		t, err := iso8601.ParseString(s)
		if err != nil {
			return err
		}
		t = t.Truncate(time.Second)
		usable := representable(t) // OPA never matched another bound
		checks = append(checks, func(now time.Time) bool {
			return usable && ((after && now.After(t)) || (!after && now.Before(t)))
		})
		return nil
	})
	return atTime(every(checks), "date-ok", "date-unauthorized"), err
}

// representable reports whether a time fits in int64 nanoseconds.
func representable(t time.Time) bool {
	return !t.Before(time.Unix(0, math.MinInt64)) && !t.After(time.Unix(0, math.MaxInt64))
}

func compileTimeOfDay(_ string, data parser.Value) (criterion, error) {
	obj, ok := data.(parser.Object)
	if !ok {
		return nil, fmt.Errorf("unsupported value type: %T", data)
	}
	tz, ok := obj["timezone"].(parser.String)
	if !ok {
		return nil, errors.New("timezone is required")
	}
	loc, err := time.LoadLocation(string(tz))
	if err != nil {
		return nil, fmt.Errorf("invalid timezone: %w", err)
	}
	clock := func(t time.Time) int { return t.Hour()*3600 + t.Minute()*60 + t.Second() }
	var checks []func(int) bool
	err = bounds(obj, func(after bool, s string) error {
		for _, layout := range []string{"3:04 PM", "3:04PM", "3 PM", "3PM", "15:04:05", "15:04"} {
			if t, err := time.Parse(layout, s); err == nil {
				bound := clock(t)
				checks = append(checks, func(now int) bool { return (after && now > bound) || (!after && now < bound) })
				return nil
			}
		}
		return fmt.Errorf("invalid time: %s", s)
	})
	matches := every(checks)
	return atTime(func(now time.Time) bool { return matches(clock(now.In(loc))) }, "time-of-day-ok", "time-of-day-unauthorized"), err
}

func compileDayOfWeek(_ string, data parser.Value) (criterion, error) {
	s, ok := data.(parser.String)
	if !ok {
		return nil, fmt.Errorf("unsupported value type: %T", data)
	}
	days, err := parseDays(string(s))
	return atTime(func(now time.Time) bool { return days[now.UTC().Weekday()] }, "day-of-week-ok", "day-of-week-unauthorized"), err
}

// parseDays parses "*" or a list such as "mon-wed,fri". Operators apply from
// left to right, and a range that runs past Saturday is empty.
func parseDays(raw string) (days [7]bool, err error) {
	text := strings.ToLower(strings.Trim(raw, " \t"))
	if text == "*" {
		return [7]bool{true, true, true, true, true, true, true}, nil
	}
	day := func(s string) (out [7]bool, err error) {
		s = strings.Trim(s, " \t")
		for i := range out {
			if name := strings.ToLower(time.Weekday(i).String()); s == name || s == name[:3] {
				out[i] = true
				return out, nil
			}
		}
		return out, fmt.Errorf("invalid day of week: %q", raw)
	}
	next := func() string {
		i := strings.IndexAny(text, ",-")
		if i < 0 {
			i = len(text)
		}
		head := text[:i]
		text = text[i:]
		return head
	}
	if days, err = day(next()); err != nil {
		return days, err
	}
	for text != "" {
		op := text[0]
		text = text[1:]
		to, err := day(next())
		if err != nil {
			return days, err
		}
		if op == ',' {
			for i := range days {
				days[i] = days[i] || to[i]
			}
			continue
		}
		on, off := false, false
		for i := range days {
			on = on || days[i]
			end := to[i]
			days[i] = on && !off
			off = off || end
		}
	}
	return days, nil
}

func compileRecord(_ string, data parser.Value) (criterion, error) {
	obj, ok := data.(parser.Object)
	if !ok {
		return nil, fmt.Errorf("unsupported value type: %T", data)
	}
	typ, ok := obj["type"].(parser.String)
	if !ok {
		return nil, errors.New("expected 'type' to be a string")
	}
	check, err := compileRecordCheck(obj)
	if err != nil {
		return nil, err
	}
	pass := criteria.Reason("record-" + string(typ) + "-ok")
	fail := criteria.Reason("record-" + string(typ) + "-unauthorized")
	return func(f *Facts) outcome {
		src, status := f.object(recordTypeDataSource, string(typ))
		if status == StatusUnavailable {
			return unavailable()
		}
		key, _ := src["foreignKey"].(string)
		if key == "" {
			return forUser(f, false, pass, fail)
		}
		id, status := f.foreignKey(key)
		if status == StatusUnavailable {
			return unavailable()
		} else if status != StatusFound && !f.signedIn() {
			// an omitted request field must not satisfy exists: false
			return forUser(f, false, pass, fail)
		}
		var rec map[string]any
		if status == StatusFound {
			if rec, status = f.object(string(typ), id); status == StatusUnavailable {
				return unavailable()
			}
		}
		return forUser(f, check(rec, status == StatusFound), pass, fail)
	}, nil
}

func compileRecordCheck(obj parser.Object) (func(rec map[string]any, found bool) bool, error) {
	if v, ok := obj["exists"]; ok {
		want, ok := v.(parser.Boolean)
		if !ok {
			return nil, fmt.Errorf("invalid 'exists', expected bool, got: %T", v)
		}
		return func(_ map[string]any, found bool) bool { return found == bool(want) }, nil
	}
	name, ok := obj["field"].(parser.String)
	if !ok {
		return nil, errors.New("expected 'field' to be a string")
	}
	var ms []match
	for _, op := range slices.Sorted(maps.Keys(obj)) {
		want := obj[op]
		switch op {
		case "type", "field":
		case "is", "=", "contains", "starts_with", "ends_with":
			if op == "=" {
				op = "is"
			}
			m, err := compileStringMatcher(parser.Object{op: want})
			if err != nil {
				return nil, err
			}
			ms = append(ms, m)
		case "has":
			m, err := compileListMatcher(parser.Object{"has": want})
			if err != nil {
				return nil, err
			}
			ms = append(ms, m)
		case "<", "<=", ">", ">=":
			n, ok := want.(parser.Number)
			if !ok {
				return nil, fmt.Errorf("invalid %q value, expected number, got: %T", op, want)
			}
			ms = append(ms, func(v any) bool {
				x, ok := v.(float64)
				if !ok {
					return false
				}
				c := compareNumber(x, n)
				return (strings.HasPrefix(op, "<") && c < 0) || (strings.HasPrefix(op, ">") && c > 0) ||
					(strings.HasSuffix(op, "=") && c == 0)
			})
		default:
			return nil, fmt.Errorf("unknown record operator: %s", op)
		}
	}
	m := every(ms)
	return func(rec map[string]any, found bool) bool {
		v, ok := path(rec, string(name))
		if !ok {
			v = ""
		}
		return found && m(v)
	}, nil
}

func compileFleetDM(_ string, data parser.Value) (criterion, error) {
	obj, ok := data.(parser.Object)
	if !ok {
		return nil, fmt.Errorf("unsupported value type: %T", data)
	}
	var checks []func(host map[string]any, now time.Time) outcome
	above := func(field, name string) {
		checks = append(checks, func(host map[string]any, _ time.Time) outcome {
			return result(positive(host[field]), criteria.Reason("fleetdm-failing-"+name), criteria.Reason("fleetdm-not-failing-"+name))
		})
	}
	anyOf := func(field, name string, want parser.Array) {
		m := member(want)
		checks = append(checks, func(host map[string]any, _ time.Time) outcome {
			return result(slices.ContainsFunc(elements(host[field]), m), criteria.Reason("fleetdm-failing-"+name), criteria.Reason("fleetdm-not-failing-"+name))
		})
	}
	for _, op := range slices.Sorted(maps.Keys(obj)) {
		v := obj[op]
		list, isList := v.(parser.Array)
		switch op {
		case "failing_any_policy":
			above("failing_policies_count", "any-policy")
		case "failing_critical_policy":
			above("failing_critical_policies_count", "critical-policy")
		case "failing_policies":
			if !isList || slices.ContainsFunc(list, func(v parser.Value) bool { n, ok := v.(parser.Number); return !ok || n.Int64() <= 0 }) {
				return nil, fmt.Errorf("invalid 'failing_policies' value %s, expected positive integers", v)
			}
			anyOf("policies_failing", "policies", list)
		case "vulnerabilities":
			if !isList || slices.ContainsFunc(list, func(v parser.Value) bool { _, ok := v.(parser.String); return !ok }) {
				return nil, fmt.Errorf("invalid 'vulnerabilities' value %s, expected strings", v)
			}
			anyOf("cves", "cves", list)
		case "last_seen_over":
			s, ok := v.(parser.String)
			d, err := time.ParseDuration(string(s))
			if !ok || err != nil {
				return nil, fmt.Errorf("invalid 'last_seen_over' duration: %s", v)
			}
			checks = append(checks, func(host map[string]any, now time.Time) outcome {
				return lastSeen(host, now, d)
			})
		}
	}
	if len(checks) != 1 {
		return nil, errors.New("expected exactly one FleetDM operator")
	}
	return func(f *Facts) outcome {
		host, status := f.fleetHost()
		switch status {
		case StatusUnavailable:
			return unavailable()
		case StatusFound:
			return checks[0](host, f.req.Now)
		}
		return result(true, "fleetdm-host-or-cert-not-found", "")
	}, nil
}

func lastSeen(host map[string]any, now time.Time, limit time.Duration) outcome {
	v, ok := host["seen_time"]
	if !ok || v == false {
		return result(true, "fleetdm-missing-seen-time", "")
	}
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || !representable(t) {
		return result(true, "unhandled", "")
	}
	age := now.Sub(t) // saturates
	return result(age > limit || age == math.MaxInt64, "fleetdm-failing-last-seen", "fleetdm-not-failing-last-seen")
}

// positive treats a count that is neither a number nor absent as failing.
func positive(v any) bool {
	switch v := v.(type) {
	case nil, bool:
		return false
	case float64:
		return v > 0
	}
	return true
}
