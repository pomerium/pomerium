package authenticate

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func TestEnsureTokenSet(t *testing.T) {
	t.Parallel()

	csrf := newCSRFCookieValidation(cryptutil.NewKey(), "_csrf", http.SameSiteLaxMode)

	verifyCookie := func(t *testing.T, rec *httptest.ResponseRecorder) string {
		cookies := rec.Result().Cookies()
		require.Len(t, cookies, 1)
		cookie := cookies[0]
		assert.Equal(t, "_csrf", cookie.Name)
		assert.Empty(t, cookie.Domain)
		assert.True(t, cookie.Secure)
		assert.True(t, cookie.HttpOnly)
		assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
		assert.Equal(t, "/", cookie.Path)
		return cookies[0].Value
	}

	t.Run("no cookie", func(t *testing.T) {
		t.Parallel()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/example/path", nil)

		csrf.EnsureCookieSet(rec, req)

		// A cookie should be set.
		verifyCookie(t, rec)
	})
	t.Run("valid cookie", func(t *testing.T) {
		t.Parallel()

		existingCookie, existingToken := getCSRFCookieAndTokenForTest(t, csrf)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/example/path", nil)
		req.AddCookie(existingCookie)

		token := csrf.EnsureCookieSet(rec, req)

		// The existing cookie should not be modified.
		assert.Empty(t, rec.Result().Cookies())
		assert.Equal(t, existingToken, token)
	})
	t.Run("invalid cookie", func(t *testing.T) {
		t.Parallel()

		// Generate a cookie with a token of the wrong length.
		wrongTokenLength := []byte("abcdefg")
		value := csrf.encode(wrongTokenLength)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/example/path", nil)

		req.AddCookie(&http.Cookie{
			Name:  "_csrf",
			Value: value,
		})

		csrf.EnsureCookieSet(rec, req)

		// The invalid cookie should be overwritten.
		verifyCookie(t, rec)
	})
}

func TestValidateToken(t *testing.T) {
	t.Parallel()

	csrf := newCSRFCookieValidation(cryptutil.NewKey(), "_csrf", http.SameSiteLaxMode)

	cookie, token := getCSRFCookieAndTokenForTest(t, csrf)
	req := httptest.NewRequest(http.MethodGet, "/example/path", nil)
	req.AddCookie(cookie)

	assert.NoError(t, csrf.ValidateToken(req, token))
	assert.ErrorContains(t, csrf.ValidateToken(req, ""), "invalid CSRF token")
	assert.ErrorContains(t, csrf.ValidateToken(req, "AAA="), "invalid CSRF token")
	assert.ErrorContains(t, csrf.ValidateToken(&http.Request{}, token), "no CSRF cookie")
	assert.ErrorContains(t, csrf.ValidateToken(&http.Request{}, ""), "no CSRF cookie")
}

func TestCSRFCookieDecodeValidation(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	newWithClock := func(key []byte, now time.Time) *csrfCookieValidation {
		c := newCSRFCookieValidation(key, "_csrf", http.SameSiteLaxMode)
		c.now = func() time.Time { return now }
		return c
	}

	t.Run("expired cookie", func(t *testing.T) {
		t.Parallel()

		key := cryptutil.NewKey()
		issuer := newWithClock(key, baseTime)
		cookie, token := getCSRFCookieAndTokenForTest(t, issuer)

		atBoundary := newWithClock(key, baseTime.Add(csrfCookieMaxAge))
		req := httptest.NewRequest(http.MethodGet, "/example/path", nil)
		req.AddCookie(cookie)
		assert.NoError(t, atBoundary.ValidateToken(req, token))

		expired := newWithClock(key, baseTime.Add(csrfCookieMaxAge+time.Second))
		assert.ErrorContains(t, expired.ValidateToken(req, token), "cookie expired")
	})

	t.Run("future clock skew", func(t *testing.T) {
		t.Parallel()

		key := cryptutil.NewKey()
		issuer := newWithClock(key, baseTime)
		cookie, token := getCSRFCookieAndTokenForTest(t, issuer)

		withinSkew := newWithClock(key, baseTime.Add(-csrfClockSkew))
		req := httptest.NewRequest(http.MethodGet, "/example/path", nil)
		req.AddCookie(cookie)
		assert.NoError(t, withinSkew.ValidateToken(req, token))

		tooFarInFuture := newWithClock(key, baseTime.Add(-csrfClockSkew-time.Second))
		assert.ErrorContains(t, tooFarInFuture.ValidateToken(req, token), "cookie timestamp is in the future")
	})

	t.Run("tampered MAC", func(t *testing.T) {
		t.Parallel()

		key := cryptutil.NewKey()
		csrf := newWithClock(key, baseTime)
		cookie, token := getCSRFCookieAndTokenForTest(t, csrf)

		raw, err := base64.RawURLEncoding.DecodeString(cookie.Value)
		require.NoError(t, err)
		raw[len(raw)-1] ^= 0xff

		req := httptest.NewRequest(http.MethodGet, "/example/path", nil)
		req.AddCookie(&http.Cookie{
			Name:  cookie.Name,
			Value: base64.RawURLEncoding.EncodeToString(raw),
		})
		assert.ErrorContains(t, csrf.ValidateToken(req, token), "invalid cookie MAC")
	})

	t.Run("wrong key", func(t *testing.T) {
		t.Parallel()

		issuer := newWithClock(cryptutil.NewKey(), baseTime)
		cookie, token := getCSRFCookieAndTokenForTest(t, issuer)

		verifier := newWithClock(cryptutil.NewKey(), baseTime)
		req := httptest.NewRequest(http.MethodGet, "/example/path", nil)
		req.AddCookie(cookie)
		assert.ErrorContains(t, verifier.ValidateToken(req, token), "invalid cookie MAC")
	})

	t.Run("malformed base64", func(t *testing.T) {
		t.Parallel()

		csrf := newWithClock(cryptutil.NewKey(), baseTime)
		_, token := getCSRFCookieAndTokenForTest(t, csrf)

		req := httptest.NewRequest(http.MethodGet, "/example/path", nil)
		req.AddCookie(&http.Cookie{
			Name:  "_csrf",
			Value: "%%%not-valid-base64%%%",
		})
		assert.ErrorContains(t, csrf.ValidateToken(req, token), "invalid base64")
	})

	t.Run("short base64", func(t *testing.T) {
		t.Parallel()

		csrf := newWithClock(cryptutil.NewKey(), baseTime)
		_, token := getCSRFCookieAndTokenForTest(t, csrf)

		req := httptest.NewRequest(http.MethodGet, "/example/path", nil)
		req.AddCookie(&http.Cookie{
			Name:  "_csrf",
			Value: base64.RawURLEncoding.EncodeToString([]byte("short")),
		})
		assert.ErrorContains(t, csrf.ValidateToken(req, token), "cookie value too short")
	})
}

func getCSRFCookieAndTokenForTest(t *testing.T, csrf *csrfCookieValidation) (*http.Cookie, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	token := csrf.EnsureCookieSet(rec, &http.Request{})
	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1, "test bug: expected CSRF cookie not set")
	require.Equal(t, csrf.name, cookies[0].Name, "test bug: expected CSRF cookie not set")
	return cookies[0], token
}
