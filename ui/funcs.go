package ui

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

var templateFuncs = template.FuncMap{
	"avatarURL":         avatarURL,
	"base64Content":     base64Content,
	"claimRows":         claimRows,
	"cssColor":          cssColor,
	"describeExpiry":    describeExpiry,
	"deviceCredentials": getDeviceCredentials,
	"dict":              dict,
	"imageURL":          imageURL,
	"isExpired":         isExpired,
	"markdown":          renderMarkdown,
}

// The Microsoft Graph photo URL requires an access token, so it can't be displayed.
const microsoftGraphPhotoURL = "https://graph.microsoft.com/v1.0/me/photo/$value"

// avatarURL returns the picture claim of the user or profile in the page data.
func avatarURL(data map[string]any) string {
	for _, key := range []string{"user", "profile"} {
		m, _ := data[key].(map[string]any)
		claims, _ := m["claims"].(map[string]any)
		picture := claims["picture"]
		if vs, ok := picture.([]any); ok && len(vs) > 0 {
			picture = vs[0]
		}
		if s, ok := picture.(string); ok && s != "" && s != microsoftGraphPhotoURL {
			return s
		}
	}
	return ""
}

// The default renderer omits raw HTML and potentially dangerous links, so don't
// enable html.WithUnsafe: the output is inserted into the page without escaping.
var markdown = goldmark.New(goldmark.WithExtensions(extension.GFM))

func renderMarkdown(src string) (template.HTML, error) {
	var buf bytes.Buffer
	if err := markdown.Convert([]byte(src), &buf); err != nil {
		return "", err
	}
	return template.HTML(buf.String()), nil //nolint:gosec
}

// base64Content returns a content attribute with the base64 encoding of the data.
// It returns the whole attribute because html/template escapes the + in attribute
// values, which would break the encoding when copied from the source of the page.
func base64Content(data []byte) template.HTMLAttr {
	return template.HTMLAttr(`content="` + base64.StdEncoding.EncodeToString(data) + `"`) //nolint:gosec
}

// cssColorPattern matches hex colors, color names, and color functions like
// rgb(1, 2, 3). It must not match anything that could end the CSS value.
var cssColorPattern = regexp.MustCompile(
	`^(?i:#([0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})|[a-z]+|(rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\([-+.,% a-z0-9]+(/[-+.% a-z0-9]+)?\))$`)

// cssColor allows color functions, which html/template otherwise blocks. It
// returns an empty string if the value isn't a color.
func cssColor(value any) template.CSS {
	str, _ := value.(string)
	str = strings.TrimSpace(str)
	if !cssColorPattern.MatchString(str) {
		return ""
	}
	return template.CSS(str) //nolint:gosec
}

// dict creates a map from alternating keys and values, to pass multiple values to a template.
func dict(kvs ...any) map[string]any {
	m := make(map[string]any, len(kvs)/2)
	for i := 0; i < len(kvs); i += 2 {
		m[kvs[i].(string)] = kvs[i+1]
	}
	return m
}

// imageURL allows data URLs for images, which html/template otherwise blocks.
// It must only be used for the source of an image.
func imageURL(rawURL string) any {
	if strings.HasPrefix(rawURL, "data:image/") {
		return template.URL(rawURL) //nolint:gosec
	}
	return rawURL
}

type deviceCredentials struct {
	Current, Other []string
}

// getDeviceCredentials splits the device credentials of the user in the page
// data by whether they are used by the current session.
func getDeviceCredentials(data map[string]any) deviceCredentials {
	user, _ := data["user"].(map[string]any)
	session, _ := data["session"].(map[string]any)
	userIDs, _ := user["deviceCredentialIds"].([]string)
	sessionCredentials, _ := session["deviceCredentials"].([]any)

	var dcs deviceCredentials
	for _, id := range userIDs {
		if slices.ContainsFunc(sessionCredentials, func(v any) bool {
			m, _ := v.(map[string]any)
			return m["id"] == id
		}) {
			dcs.Current = append(dcs.Current, id)
		} else {
			dcs.Other = append(dcs.Other, id)
		}
	}
	return dcs
}

type claimRow struct {
	Label  string
	Values []string
	IsID   bool
}

// claimRows converts claims into labeled rows sorted by claim name. Nested
// objects are flattened into a row for each of their fields.
func claimRows(claims map[string]any) []claimRow {
	var rows []claimRow
	for _, name := range slices.Sorted(maps.Keys(claims)) {
		rows = appendClaimRows(rows, name, claims[name])
	}
	return rows
}

func appendClaimRows(rows []claimRow, name string, value any) []claimRow {
	if m, ok := value.(map[string]any); ok {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			rows = appendClaimRows(rows, name+" "+k, m[k])
		}
		return rows
	}

	return append(rows, claimRow{
		Label:  startCase(name),
		Values: appendClaimValues(nil, name, value),
		IsID:   slices.Contains([]string{"groups", "jti", "oid", "tid", "wids"}, name),
	})
}

func appendClaimValues(dst []string, name string, value any) []string {
	switch v := value.(type) {
	case []any:
		for _, vv := range v {
			dst = appendClaimValues(dst, name, vv)
		}
		return dst
	case string:
		return append(dst, v)
	case float64:
		if slices.Contains([]string{"exp", "iat", "nbf", "auth_time"}, name) {
			return append(dst, time.Unix(int64(v), 0).UTC().Format(time.RFC3339))
		}
		// avoid the exponent %v uses for large numbers
		return append(dst, strconv.FormatFloat(v, 'f', -1, 64))
	default:
		bs, err := json.Marshal(v)
		if err != nil {
			return append(dst, fmt.Sprint(v))
		}
		return append(dst, string(bs))
	}
}

// startCase converts a claim name like "email_verified" or "emailVerified" to "Email Verified".
func startCase(name string) string {
	var sb strings.Builder
	var prev rune
	rs := []rune(name)
	for i, r := range rs {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			prev = 0
			continue
		}
		startsWord := prev == 0 ||
			unicode.IsDigit(prev) != unicode.IsDigit(r) ||
			unicode.IsLower(prev) && unicode.IsUpper(r) ||
			// the last letter of an acronym starts the next word: "XMLHttp" is "XML Http"
			unicode.IsUpper(prev) && unicode.IsUpper(r) && i+1 < len(rs) && unicode.IsLower(rs[i+1])
		if startsWord {
			if sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteRune(unicode.ToUpper(r))
		} else {
			sb.WriteRune(r)
		}
		prev = r
	}
	return sb.String()
}

// isExpired returns true if the expiry is in the past. A zero expiry never expires.
func isExpired(expiry time.Time) bool {
	return !expiry.IsZero() && expiry.Before(time.Now())
}

// describeExpiry describes an expiry relative to now using the largest unit.
func describeExpiry(expiry time.Time) string {
	if expiry.IsZero() {
		return "no expiry"
	}
	d := time.Since(expiry)
	var s string
	switch a := max(d, -d); {
	case a >= 24*time.Hour:
		s = fmt.Sprintf("%dd", a/(24*time.Hour))
	case a >= time.Hour:
		s = fmt.Sprintf("%dh", a/time.Hour)
	case a >= time.Minute:
		s = fmt.Sprintf("%dm", a/time.Minute)
	default:
		s = fmt.Sprintf("%ds", a/time.Second)
	}
	if d > 0 {
		return "expired " + s + " ago"
	}
	return "expires in " + s
}
