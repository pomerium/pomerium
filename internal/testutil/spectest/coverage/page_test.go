package coverage

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUnwrap(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, text, expected string }{
		{"paragraph", "one\ntwo\n**three**\n\nfour\nfive", "one two **three**\n\nfour five"},
		{"list", "- one\n  two\n- three\n\n1. four\n   five\n2. six", "- one two\n- three\n\n1. four five\n2. six"},
		{"nested list", "- one\n  - two\n    three", "- one\n  - two three"},
		{"definition", "**one**\n: two\n  three\n\nfour", "**one**\n: two three\n\nfour"},
		{"list after a paragraph", "one:\n- two", "one:\n- two"},
		{"heading", "# one\ntwo\n# three", "# one\ntwo\n# three"},
		{"code", "one\n```\ntwo\nthree\n\nfour\n```\nfive\nsix", "one\n```\ntwo\nthree\n\nfour\n```\nfive six"},
		{"table", "| one |\n| --- |\n| two |", "| one |\n| --- |\n| two |"},
		{"front matter", "---\ntitle: one\ndescription: two\n---\n\nthree\n", "---\ntitle: one\ndescription: two\n---\n\nthree\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.expected, unwrap(tc.text))
		})
	}
}
