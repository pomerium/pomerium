package ui

import (
	"html/template"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClaimRows(t *testing.T) {
	t.Parallel()

	assert.Empty(t, claimRows(nil))
	assert.Equal(t, []claimRow{
		{Label: "Address City", Values: []string{"Paris"}},
		{Label: "Address Geo Lat", Values: []string{"1.5"}},
		{Label: "Aud", Values: []string{"a", "b"}},
		{Label: "Email Verified", Values: []string{"true"}},
		{Label: "Empty"},
		{Label: "Exp", Values: []string{"2030-01-02T03:04:05Z", "not a number"}},
		{Label: "Groups", Values: []string{"g1", "g2"}, IsID: true},
		{Label: "Nested", Values: []string{`{"a":1}`, "null"}},
		{Label: "Number", Values: []string{"123456789012"}},
	}, claimRows(map[string]any{
		"address":        map[string]any{"city": "Paris", "geo": map[string]any{"lat": 1.5}},
		"aud":            []any{"a", "b"},
		"email_verified": []any{true},
		"empty":          []any{},
		"exp":            []any{float64(1893553445), "not a number"},
		"groups":         []any{"g1", "g2"},
		"nested":         []any{map[string]any{"a": 1}, nil},
		"number":         float64(123456789012),
	}))
}

func TestStartCase(t *testing.T) {
	t.Parallel()

	for in, expect := range map[string]string{
		"":                           "",
		"at_hash":                    "At Hash",
		"emailVerified":              "Email Verified",
		"XMLHttpRequest":             "XML Http Request",
		"__FOO_BAR__":                "FOO BAR",
		"oauth2 id":                  "Oauth 2 Id",
		"https://example.com/groups": "Https Example Com Groups",
		"éa_b":                       "Éa B",
	} {
		assert.Equal(t, expect, startCase(in), in)
	}
}

func TestGetDeviceCredentials(t *testing.T) {
	t.Parallel()

	assert.Equal(t, deviceCredentials{}, getDeviceCredentials(nil))
	assert.Equal(t, deviceCredentials{
		Current: []string{"b"},
		Other:   []string{"a", "c"},
	}, getDeviceCredentials(map[string]any{
		"user":    map[string]any{"deviceCredentialIds": []string{"a", "b", "c"}},
		"session": map[string]any{"deviceCredentials": []any{map[string]any{"typeId": "any", "id": "b"}}},
	}))
}

func TestExpiry(t *testing.T) {
	t.Parallel()

	// the extra time avoids crossing into the next unit while the test runs
	const extra = 30 * time.Second
	for _, tc := range []struct {
		offset  time.Duration
		expect  string
		expired bool
	}{
		{50*time.Hour + extra, "expires in 2d", false},
		{3*time.Hour + extra, "expires in 3h", false},
		{42*time.Minute + extra, "expires in 42m", false},
		{-42*time.Minute - extra, "expired 42m ago", true},
	} {
		expiry := time.Now().Add(tc.offset)
		assert.Equal(t, tc.expect, describeExpiry(expiry))
		assert.Equal(t, tc.expired, isExpired(expiry))
	}
	assert.Equal(t, "no expiry", describeExpiry(time.Time{}))
	assert.False(t, isExpired(time.Time{}))
}

func TestImageURL(t *testing.T) {
	t.Parallel()

	assert.Equal(t, template.URL("data:image/png;base64,AA=="), imageURL("data:image/png;base64,AA=="))
	for _, u := range []string{"https://example.com/logo.png", "data:text/html,x", "javascript:alert(1)"} {
		assert.Equal(t, u, imageURL(u), "should leave the URL for html/template to check")
	}
}

func TestRenderPage_LogoURL(t *testing.T) {
	t.Parallel()

	for in, expect := range map[string]string{
		"data:image/png;base64,AA==":   `src="data:image/png;base64,AA=="`,
		"https://example.com/logo.png": `src="https://example.com/logo.png"`,
		"javascript:alert(1)":          `src="#ZgotmplZ"`,
	} {
		bs, err := RenderPage("SignedOut", "Signed Out", map[string]any{"logoUrl": in})
		require.NoError(t, err)
		assert.Contains(t, string(bs), `<img alt="Logo" `+expect)
	}
}

func TestDict(t *testing.T) {
	t.Parallel()

	m, err := dict("a", 1, "b", "c")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"a": 1, "b": "c"}, m)
	_, err = dict("a")
	require.Error(t, err)
	_, err = dict(1, 2)
	require.Error(t, err)
}

func TestCSSColor(t *testing.T) {
	t.Parallel()

	for _, color := range []string{
		"#fff", "#FFFFFF", "#6F43E7cc", "rebeccapurple",
		"rgb(10, 20, 30)", "RGBA(10, 20, 30, 0.5)", "hsl(120deg 50% 50% / 0.5)", "oklch(0.5 0.1 -20)", "color(display-p3 1 0 0)",
	} {
		assert.Equal(t, template.CSS(color), cssColor(color))

		bs, err := RenderPage("SignedOut", "Signed Out", map[string]any{"primaryColor": color})
		require.NoError(t, err)
		assert.Contains(t, string(bs), "--primary: light-dark(\n      "+color+",\n      "+color+"\n    );")
	}
	for _, color := range []any{
		nil, 1, "", "#12345", "#ggg", "red; color: blue", "red}", "rgb(1, 2, 3", "rgb(1, 2, 3))", "rgb(1, 2, 3); x: (1)",
		"url(https://example.com)", "expression(1)", "rgb(url(x))", "rgb(/**/)", "rgb(1//2)", "rgb(1,\n2, 3)", "</style>",
	} {
		assert.Empty(t, cssColor(color), "%v", color)

		bs, err := RenderPage("SignedOut", "Signed Out", map[string]any{"primaryColor": color})
		require.NoError(t, err)
		assert.Contains(t, string(bs), "--primary: light-dark(\n      #6F43E7,\n      #6F43E7\n    );")
	}
}
