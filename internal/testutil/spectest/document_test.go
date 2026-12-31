package spectest

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeclared(t *testing.T) {
	t.Parallel()

	declared, err := Declared(fstest.MapFS{
		"rfc1/requirements.go": {Data: []byte(`package rfc1

const (
	// One: The server MUST answer
	// one of:
	//   - "yes"
	//   - "no",
	//     politely
	One spectest.Requirement = "rfc1.One https://a#1"

	// Two: It SHOULD wait.
	Two spectest.Requirement = "rfc1.Two https://a#2"
)
`)},
		"rfc1/other.go": {Data: []byte("package rfc1\n\n// Three: It MAY.\nconst Three = 3\n")},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]Declaration{
		"rfc1.One": {File: "rfc1/requirements.go", Line: 9, Text: `The server MUST answer one of: • "yes" • "no", politely`},
		"rfc1.Two": {File: "rfc1/requirements.go", Line: 12, Text: "It SHOULD wait."},
	}, declared)
}

func TestReference(t *testing.T) {
	t.Parallel()

	document := Document{Requirements: []Requirement{
		"a.One u#section-1", "a.Two u#section-1.2", "a.Three u#section-12", "a.Four u#overview",
	}}
	assert.Equal(t, document.Requirements[:2], Reference{document, []string{"1"}}.Requirements())
	assert.Equal(t, document.Requirements[1:2], Reference{document, []string{"1.2"}}.Requirements())
	assert.Equal(t, document.Requirements, Reference{Document: document}.Requirements())
	assert.Equal(t, document.Requirements[2:], Reference{document, []string{"12", "overview"}}.Requirements())
	assert.Empty(t, Reference{document, []string{"2"}}.Requirements())
}
