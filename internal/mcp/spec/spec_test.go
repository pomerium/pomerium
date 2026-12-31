package spec

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/internal/testutil/spectest"
)

func TestOutOfScope(t *testing.T) {
	t.Parallel()

	cited, err := spectest.Cited(os.DirFS(".."), "github.com/pomerium/pomerium/internal/mcp/spec")
	require.NoError(t, err)
	require.NotEmpty(t, cited)

	listed := make(map[spectest.Requirement]int)
	for r, comment := range outOfScope {
		listed[r]++
		assert.NotEmpty(t, comment, "%s needs a comment", r.Name())
	}
	for _, n := range narrowed {
		assert.Subset(t, n.document.Requirements, n.except, n.document.Title)
		assert.NotEmpty(t, n.comment, n.document.Title)
		for _, r := range n.document.Requirements {
			if n.excludes(r) {
				listed[r]++
			}
		}
	}
	for r, original := range repeats {
		listed[r]++
		assert.NotContains(t, repeats, original, "%s repeats a repetition", r.Name())
	}
	for r, reference := range references {
		listed[r]++
		assert.NotEmpty(t, reference.Requirements(), "%s refers to nothing", r.Name())
	}
	for r, n := range listed {
		assert.Equal(t, 1, n, "%s is listed more than once", r.Name())
		assert.Empty(t, cited[r.Name()], "a test cites %s, so it is in scope", r.Name())
	}
}

func TestNarrowing(t *testing.T) {
	t.Parallel()

	n := narrowing{
		document: spectest.Document{Requirements: []spectest.Requirement{"a.In", "a.Out"}},
		except:   []spectest.Requirement{"a.In"},
	}
	assert.False(t, n.excludes("a.In"))
	assert.True(t, n.excludes("a.Out"))
	assert.False(t, n.excludes("b.Other"))
}

func TestDocumentsHaveTheirOwnRequirements(t *testing.T) {
	t.Parallel()

	declared, err := spectest.Declared(os.DirFS("."))
	require.NoError(t, err)
	seen := make(map[string]bool)
	for _, d := range Documents() {
		for _, r := range d.Requirements {
			assert.NotEmpty(t, declared[r.Name()].Text, r.Name())
			seen[r.Name()] = true
		}
	}
	assert.Len(t, seen, len(declared))
}
