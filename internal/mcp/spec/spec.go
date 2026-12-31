// Package spec gathers the requirements of the parts of the MCP standard that
// concern Pomerium, and of the documents they build on. Each document has a
// package below, with its text and with the requirements that package gen
// extracted from it, for Pomerium's tests to cite.
//
// The requirements that need no test are in outofscope.go. To read the documents
// with the tests that cite each of the others in the margin, run make mcp-spec-serve.
//
// To move to a new version of a document, replace its text and run go generate.
// A name survives if the words it is made of do. Otherwise the tests that cite
// it no longer compile, and need another look.
package spec

import (
	"github.com/pomerium/pomerium/internal/mcp/spec/cimd"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpauth"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpauthsec"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpbase"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpdiscovery"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcphttp"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpregistration"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpsec"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcptools"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcptransport"
	"github.com/pomerium/pomerium/internal/mcp/spec/oauth21"
	"github.com/pomerium/pomerium/internal/mcp/spec/rfc7591"
	"github.com/pomerium/pomerium/internal/mcp/spec/rfc8414"
	"github.com/pomerium/pomerium/internal/testutil/spectest"
)

//go:generate go run ./gen

// Documents returns every document.
func Documents() []spectest.Document {
	return []spectest.Document{
		mcpauth.Document, mcpdiscovery.Document, mcpregistration.Document, mcpauthsec.Document, mcpsec.Document,
		mcpbase.Document, mcptransport.Document, mcphttp.Document, mcptools.Document,
		oauth21.Document, cimd.Document, rfc7591.Document, rfc8414.Document,
	}
}

// Original returns the requirement that r repeats, or "" if there is none.
func Original(r spectest.Requirement) spectest.Requirement {
	return repeats[r]
}

// Refers returns where the rules are that r says to follow, if that is all it says.
func Refers(r spectest.Requirement) (reference spectest.Reference, ok bool) {
	reference, ok = references[r]
	return reference, ok
}

// Why returns why r does not apply to Pomerium or cannot be tested, or "".
func Why(r spectest.Requirement) string {
	for _, n := range narrowed {
		if n.excludes(r) {
			return n.comment
		}
	}
	return outOfScope[r]
}
