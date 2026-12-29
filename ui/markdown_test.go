package ui

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/contextutil"
)

func TestRenderMarkdown(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, src, expect string
	}{
		{"empty", "", ""},
		{"bold", "access this **URL**.", "<p>access this <strong>URL</strong>.</p>\n"},
		{"link", "[help](https://example.com/a%20b)", "<p><a href=\"https://example.com/a%20b\">help</a></p>\n"},
		{"bare url", "https://example.com", "<p><a href=\"https://example.com\">https://example.com</a></p>\n"},
		{"special characters", "a < b & c", "<p>a &lt; b &amp; c</p>\n"},
		{"javascript link", "[x](javascript:alert(1))", "<p><a href=\"\">x</a></p>\n"},
		{"raw html", "<script>alert(1)</script>", "<!-- raw HTML omitted -->\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			actual, err := renderMarkdown(tc.src)
			require.NoError(t, err)
			assert.Equal(t, tc.expect, string(actual))
		})
	}
}

func TestRenderPage_ErrorMarkdown(t *testing.T) {
	t.Parallel()

	bs, err := RenderPage("Error", "Error", map[string]any{
		"status":                     403,
		"statusText":                 "**not markdown**",
		"description":                "**description**",
		"errorMessageFirstParagraph": "**message**",
		"policyEvaluationTraces": []contextutil.PolicyEvaluationTrace{
			{ID: "p1", Deny: true, Explanation: "**explanation**", Remediation: "**remediation**"},
		},
	})
	require.NoError(t, err)

	for _, s := range []string{"description", "message", "explanation", "remediation"} {
		assert.Contains(t, string(bs), "<strong>"+s+"</strong>")
	}
	assert.Contains(t, string(bs), "403 **not markdown**")
}
