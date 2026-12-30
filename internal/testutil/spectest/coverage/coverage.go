// Package coverage serves the documents of a specification, with the requirements
// marked by status and notes in the margin about the tests that cite them.
package coverage

import (
	"strings"

	"github.com/pomerium/pomerium/internal/testutil/spectest"
)

// A Site has a page for each document.
type Site struct {
	Documents []spectest.Document
	Package   string // the import path that the packages of the documents are directly below
	Dir       string // the directory of Package
	Tests     string // the directory of the tests that cite the requirements, with Dir in it

	// Why returns why a requirement needs no test, or "".
	Why func(spectest.Requirement) string
	// Original returns the requirement that another one repeats, or "".
	Original func(spectest.Requirement) spectest.Requirement
	// Refers returns where the rules are that a requirement says to follow, if
	// that is all it says.
	Refers func(spectest.Requirement) (spectest.Reference, bool)
}

type status string

const (
	covered    status = "Covered"
	partial    status = "Partial"
	deviates   status = "Deviates"
	untested   status = "Untested"
	outOfScope status = "Out of scope"
)

var statuses = []status{covered, partial, deviates, untested, outOfScope}

// Class returns the CSS class of s.
func (s status) Class() string {
	return strings.ReplaceAll(strings.ToLower(string(s)), " ", "-")
}

func (s Site) statusOf(r spectest.Requirement, citations []spectest.Citation) status {
	if len(citations) == 0 {
		if _, refers := s.Refers(r); refers || s.Original(r) != "" || s.Why(r) != "" {
			return outOfScope
		}
		return untested
	}
	var deviations int
	for _, c := range citations {
		if c.Deviation != "" {
			deviations++
		}
	}
	switch deviations {
	case 0:
		return covered
	case len(citations):
		return deviates
	}
	return partial
}

func packageName(r spectest.Requirement) string {
	pkg, _, _ := strings.Cut(r.Name(), ".")
	return pkg
}
