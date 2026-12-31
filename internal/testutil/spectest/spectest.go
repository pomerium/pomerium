// Package spectest records which requirements of a specification a test covers,
// or shows the code to depart from, and finds those records in the source.
package spectest

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A Requirement is its own name and the URL of the section that states it,
// separated by a space.
type Requirement string

// Name returns the first part of r.
func (r Requirement) Name() string {
	name, _, _ := strings.Cut(string(r), " ")
	return name
}

// Anchor returns the anchor of the section that states r.
func (r Requirement) Anchor() string {
	_, anchor, _ := strings.Cut(string(r), "#")
	return anchor
}

// Covers records that t checks rs. A table test lists them for each row in a field
// named covers, next to the name of the row.
func Covers(t testing.TB, rs ...Requirement) {
	t.Helper()
	for _, r := range rs {
		t.Attr("covers", string(r))
	}
}

// Deviates records that the code under test departs from r, and why. The ticket is empty
// if none is filed. The check asserts what r requires: t fails once it holds.
func Deviates(t testing.TB, r Requirement, ticket, why string, check func(t require.TestingT)) {
	t.Helper()
	RecordDeviation(t, r, ticket, why)
	e := &expectedFailure{t: t}
	e.run(check)
	if !e.failed {
		t.Errorf("%s is met now: replace spectest.Deviates with spectest.Covers", r.Name())
	}
}

// RecordDeviation is Deviates for a test that fails until r is met,
// because its check does not fail reliably enough to be expected to.
func RecordDeviation(t testing.TB, r Requirement, ticket, why string) {
	t.Helper()
	t.Attr("deviates", string(r)+" "+deviation(ticket, why))
}

func deviation(ticket, why string) string {
	if ticket == "" {
		ticket = "no ticket"
	}
	return ticket + ": " + why
}

type expectedFailure struct {
	t      testing.TB
	failed bool
}

func (e *expectedFailure) run(check func(t require.TestingT)) {
	defer func() {
		if p := recover(); p != nil && p != any(e) {
			panic(p)
		}
	}()
	check(e)
}

func (e *expectedFailure) Errorf(format string, args ...any) {
	e.t.Helper()
	e.failed = true
	e.t.Logf("expected: "+format, args...)
}

// FailNow panics with e, so that run stops the check but not the test.
func (e *expectedFailure) FailNow() {
	e.failed = true
	panic(e)
}
