package ui

import (
	"encoding/base64"
	"encoding/xml"
	"html"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/contextutil"
)

func TestRenderPage_SignOutConfirm(t *testing.T) {
	t.Parallel()

	// the URL is signed, so it must not be changed
	signOutURL := "https://authenticate.example.com/.pomerium/sign_out?pomerium_redirect_uri=https%3A%2F%2Fexample.com%2Fa%3Fb%3Dc%2Bd&pomerium_signature=ab-_%3D%3D"
	bs, err := RenderPage("SignOutConfirm", "Confirm Sign Out", map[string]any{"url": signOutURL})
	require.NoError(t, err)

	m := regexp.MustCompile(`<a role="button" href="([^"]*)">Logout</a>`).FindSubmatch(bs)
	require.NotNil(t, m)
	assert.Equal(t, signOutURL, html.UnescapeString(string(m[1])))
	assert.NotContains(t, string(bs), `class="menu"`, "should hide the account menu")
}

func TestRenderPage_SignedOut(t *testing.T) {
	t.Parallel()

	bs, err := RenderPage("SignedOut", "Signed Out", nil)
	require.NoError(t, err)
	assert.Contains(t, string(bs), "User has been logged out.")
	assert.NotContains(t, string(bs), `class="menu"`, "should hide the account menu")
}

func TestRenderPage_EncryptedBuildInformation(t *testing.T) {
	t.Parallel()

	for _, page := range []string{"DeviceEnrolled", "Error", "UserInfo"} {
		// encodes to +/+/, which must not be escaped
		bs, err := RenderPage(page, page, map[string]any{"encryptedBuildInformation": []byte{0xfb, 0xff, 0xbf}})
		require.NoError(t, err)
		assert.Contains(t, string(bs), `<meta name="encrypted-build-information" content="+/+/" />`)

		bs, err = RenderPage(page, page, map[string]any{"encryptedBuildInformation": []byte(nil)})
		require.NoError(t, err)
		assert.NotContains(t, string(bs), "encrypted-build-information")
	}
}

func TestRenderPage_Favicon(t *testing.T) {
	t.Parallel()

	bs, err := RenderPage("SignedOut", "Signed Out", nil)
	require.NoError(t, err)
	m := regexp.MustCompile(`<link rel="icon" href="data:image/svg\+xml;base64,([^"]*)" />`).FindSubmatch(bs)
	require.NotNil(t, m)
	icon, err := base64.StdEncoding.DecodeString(string(m[1]))
	require.NoError(t, err)
	var svg struct {
		XMLName xml.Name `xml:"http://www.w3.org/2000/svg svg"`
	}
	require.NoError(t, xml.Unmarshal(icon, &svg))

	bs, err = RenderPage("SignedOut", "Signed Out", map[string]any{"faviconUrl": "https://example.com/icon.png"})
	require.NoError(t, err)
	assert.Contains(t, string(bs), `<link rel="icon" href="https://example.com/icon.png" />`)
}

func TestRenderPage_LogoURL(t *testing.T) {
	t.Parallel()

	for in, expect := range map[string]string{
		"data:image/png;base64,AA==":   `src="data:image/png;base64,AA=="`,
		"https://example.com/logo.png": `src="https://example.com/logo.png"`,
		"data:text/html,x":             `src="#ZgotmplZ"`,
		"javascript:alert(1)":          `src="#ZgotmplZ"`,
	} {
		bs, err := RenderPage("SignedOut", "Signed Out", map[string]any{"logoUrl": in})
		require.NoError(t, err)
		assert.Contains(t, string(bs), `<img alt="Logo" `+expect)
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

func TestRenderPage_Unknown(t *testing.T) {
	t.Parallel()

	_, err := RenderPage("NotAPage", "Not a Page", nil)
	assert.ErrorContains(t, err, "NotAPage")
}
