package oidcbridge

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/handlers"
	"github.com/pomerium/pomerium/internal/oidcbridge/tokens"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/nullable"
)

func TestConfiguration(t *testing.T) {
	h, err := NewHandlers(nil, nil, exampleConfig())
	require.NoError(t, err)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	h.HandleOIDCConfiguration(w, r)
	res := w.Result()
	assert.Equal(t, res.StatusCode, http.StatusOK)
	b, _ := io.ReadAll(res.Body)
	assert.JSONEq(t, `{
		"authorization_endpoint": "https://authenticate.example.com/oidc/auth",
		"code_challenge_methods_supported": [
			"S256"
		],
		"end_session_endpoint": "https://authenticate.example.com/.pomerium/sign_out",
		"grant_types_supported": [
			"authorization_code"
		],
		"id_token_signing_alg_values_supported": [
			"RS256"
		],
		"issuer": "https://authenticate.example.com",
		"jwks_uri": "https://authenticate.example.com/oidc/jwks.json",
		"response_types_supported": [
			"code"
		],
		"scopes_supported": [
			"openid"
		],
		"subject_types_supported": [
			"public"
		],
		"token_endpoint": "https://authenticate.example.com/oidc/token",
		"token_endpoint_auth_methods_supported": [
			"client_secret_basic",
			"client_secret_post"
		],
		"userinfo_endpoint": "https://authenticate.example.com/oidc/userinfo"
	}`, string(b))
}

func TestJWKSEndpoint(t *testing.T) {
	// The ID token signing key is derived from the shared secret, so by holding
	// the shared secret fixed here, we can assert on the exact JWKS output.
	fixedSharedSecret := []byte("12345678901234567890123456789012")
	o := exampleConfig()
	o.SharedKey = base64.StdEncoding.EncodeToString(fixedSharedSecret)
	h, err := NewHandlers(nil, nil, o)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/oidc/jwks.json", nil)
	h.HandleJWKS(w, r)
	res := w.Result()
	assert.Equal(t, res.StatusCode, http.StatusOK)
	b, _ := io.ReadAll(res.Body)
	assert.JSONEq(t, `{
		"keys": [
			{
				"use": "sig",
				"kty": "RSA",
				"kid": "9ba042dcf43784c5003a468dfe6447a85bcf18e93b9f1c78582b7aefdb6db4ca",
				"alg": "RS256",
				"n": "8FG_B51k0uoBy8-WK9MDkbv8lFE_nxvGBlnn7Algb3TdYPY6qrcW1qdQsny0oHv2RiLvLVjkk1SaCXtiUwQ2HQsoaArnpl69tpEB6MDSarOa5aP7D26v2nkXpV1u-49_j0JJKgWkQnPH-HQvRwKhBpM_pF_tEBsFK8thaZbGFV7jW15a9zNvhiqqEaZtNL4KjQlIStGucbiyr9NZ6Mqr5W9uWcyZNilUXVaNx5RO9TXll-FvtR3vGL8ZExXhyySRuc741ypfeyQfE0hObBpPXVmC91uzim79aXQO_0vTCgD4AyqtaD6cdPOYKkTq7CaPFV-eO40rNQyholMKKBMfNME8PUARXlKojLiE9IRm04oF2sd9W5f4z2bEkeXyKKoGf4jhpMShkS_w8iYDqyX8dLIg-t5pj6kiEozOoVSQSW5QTV7AixRaiG6Io0HkD8TPdWlVZuIuC4O1kSUsq8NC0I9M0KYDPBHV2nl2JuG3XmwYTXS3g9rzRhfj-wBReDEWhiOEXpXGbl1QRuBNK_NUF3CLubSgmqYtoM1SFm0MSnnE4gJ-vUw9guqcj3_W5td_n0YFOtmcdE9EN5nBrck3_Pc10pwlbdrZgbY3UHd1kckPsEleoTWQvqMi5SlPYEn1_dS-WTjL8tyxvX9rno41V1hbHVtU5-DhIF5kaJwsHok",
				"e": "AQAB"
			}
		]
	}`, string(b))
}

func mockGetSessionHandle(sh *session.Handle, err error) func(*http.Request) (*session.Handle, error) {
	return func(*http.Request) (*session.Handle, error) {
		return sh, err
	}
}

func TestHandleAuth(t *testing.T) {
	h, err := NewHandlers(nil, nil, exampleConfig())
	require.NoError(t, err)

	t.Run("no client_id", func(t *testing.T) {
		q := url.Values{
			"redirect_uri":  {"https://pkce.example.com/callback"},
			"response_type": {"code"},
			"scope":         {"openid"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, _ := io.ReadAll(res.Body)
		assert.Contains(t, string(b), "missing client_id")
	})

	t.Run("no redirect_uri", func(t *testing.T) {
		q := url.Values{
			"client_id":     {"https://pkce.example.com"},
			"response_type": {"code"},
			"scope":         {"openid"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, _ := io.ReadAll(res.Body)
		assert.Contains(t, string(b), "missing redirect_uri")
	})

	t.Run("invalid redirect_uri", func(t *testing.T) {
		q := url.Values{
			"client_id":     {"https://pkce.example.com"},
			"redirect_uri":  {"https://other.example.com/callback"},
			"response_type": {"code"},
			"scope":         {"openid"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		r.Header.Set("Accept", "application/json") // the HTML page renders the URLs as links
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, _ := io.ReadAll(res.Body)
		assert.Contains(t, string(b), `redirect_uri https://other.example.com/callback does not match client_id https://pkce.example.com`)
	})

	t.Run("invalid code_challenge_method", func(t *testing.T) {
		q := url.Values{
			"client_id":             {"https://pkce.example.com"},
			"redirect_uri":          {"https://pkce.example.com/callback"},
			"code_challenge_method": {"plain"},
			"response_type":         {"code"},
			"scope":                 {"openid"},
			"state":                 {"example-state"}, // should be propagated even for an error response
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusFound, res.StatusCode)
		require.NoError(t, err)
		assert.Equal(t, "https://pkce.example.com/callback?error=invalid_request&error_description=unsupported+code_challenge_method&state=example-state", res.Header.Get("Location"))
	})

	t.Run("invalid code_challenge", func(t *testing.T) {
		q := url.Values{
			"client_id":             {"https://pkce.example.com"},
			"redirect_uri":          {"https://pkce.example.com/callback"},
			"code_challenge":        {"foobar"},
			"code_challenge_method": {"S256"},
			"response_type":         {"code"},
			"scope":                 {"openid"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusFound, res.StatusCode)
		require.NoError(t, err)
		assert.Equal(t, "https://pkce.example.com/callback?error=invalid_request&error_description=invalid+code_challenge", res.Header.Get("Location"))
	})

	t.Run("nonce too large", func(t *testing.T) {
		q := url.Values{
			"client_id":     {"https://non-pkce.example.com"},
			"redirect_uri":  {"https://non-pkce.example.com/callback"},
			"response_type": {"code"},
			"scope":         {"openid"},
			"nonce":         {strings.Repeat("A", 2000)},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusFound, res.StatusCode)
		require.NoError(t, err)
		assert.Equal(t, "https://non-pkce.example.com/callback?error=invalid_request&error_description=nonce+too+large", res.Header.Get("Location"))
	})

	t.Run("request not supported", func(t *testing.T) {
		q := url.Values{
			"client_id":     {"https://pkce.example.com"},
			"redirect_uri":  {"https://pkce.example.com/callback"},
			"response_type": {"code"},
			"scope":         {"openid"},
			"request":       {"e30."},
		}
		w := httptest.NewRecorder()
		h.HandleAuth(w, httptest.NewRequest(
			http.MethodGet, "/oidc/auth?"+q.Encode(), nil,
		))
		location, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "request_not_supported", location.Query().Get("error"))
	})

	t.Run("unsupported response type", func(t *testing.T) {
		q := url.Values{
			"client_id":     {"https://pkce.example.com"},
			"redirect_uri":  {"https://pkce.example.com/callback"},
			"response_type": {"token"},
			"scope":         {"openid"},
		}
		w := httptest.NewRecorder()
		h.HandleAuth(w, httptest.NewRequest(
			http.MethodGet, "/oidc/auth?"+q.Encode(), nil,
		))
		location, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "unsupported_response_type", location.Query().Get("error"))
	})

	t.Run("invalid scope", func(t *testing.T) {
		q := url.Values{
			"client_id":     {"https://pkce.example.com"},
			"redirect_uri":  {"https://pkce.example.com/callback"},
			"response_type": {"code"},
			"scope":         {"profile"},
		}
		w := httptest.NewRecorder()
		h.HandleAuth(w, httptest.NewRequest(
			http.MethodGet, "/oidc/auth?"+q.Encode(), nil,
		))
		location, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "invalid_scope", location.Query().Get("error"))

		q2 := url.Values{
			"client_id":     {"https://pkce.example.com"},
			"redirect_uri":  {"https://pkce.example.com/callback"},
			"response_type": {"code"},
			"scope":         {"openid profile"},
		}
		w2 := httptest.NewRecorder()
		h.HandleAuth(w2, httptest.NewRequest(
			http.MethodGet, "/oidc/auth?"+q2.Encode(), nil,
		))
		location, err = url.Parse(w2.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "invalid_scope", location.Query().Get("error"))

		q3 := url.Values{
			"client_id":     {"https://pkce.example.com"},
			"redirect_uri":  {"https://pkce.example.com/callback"},
			"response_type": {"code"},
			"scope":         {""},
		}
		w3 := httptest.NewRecorder()
		h.HandleAuth(w3, httptest.NewRequest(
			http.MethodGet, "/oidc/auth?"+q3.Encode(), nil,
		))
		location, err = url.Parse(w3.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "invalid_scope", location.Query().Get("error"))
	})

	t.Run("internal error", func(t *testing.T) {
		getSessionHandler := mockGetSessionHandle(nil, errors.New("internal error message"))
		h, err := NewHandlers(getSessionHandler, nil, exampleConfig())
		require.NoError(t, err)

		q := url.Values{
			"client_id":     {"https://non-pkce.example.com"},
			"redirect_uri":  {"https://non-pkce.example.com/callback"},
			"response_type": {"code"},
			"scope":         {"openid"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusFound, res.StatusCode)
		require.NoError(t, err)
		assert.Equal(t, "https://non-pkce.example.com/callback?error=server_error&error_description=could+not+retrieve+session", res.Header.Get("Location"))
	})

	t.Run("ok", func(t *testing.T) {
		sh := &session.Handle{
			Id: "session-id",
		}
		getSessionHandler := mockGetSessionHandle(sh, nil)
		h, err := NewHandlers(getSessionHandler, nil, exampleConfig())
		require.NoError(t, err)

		q := url.Values{
			"client_id":             {"https://pkce.example.com"},
			"nonce":                 {"example-nonce"},
			"code_challenge_method": {"S256"},
			"code_challenge":        {"QTytuADJyhDFCbcVU_m4Vkdbpy36C9a-6i0Yo25m0-s"},
			"redirect_uri":          {"https://pkce.example.com/callback"},
			"response_type":         {"code"},
			"scope":                 {"openid"},
			"state":                 {"example-state"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusFound, res.StatusCode)

		location := res.Header.Get("Location")
		assert.True(t, strings.HasPrefix(location, "https://pkce.example.com/callback"))
		assert.False(t, strings.Contains(location, "error"))

		u, err := url.Parse(res.Header.Get("Location"))
		require.NoError(t, err)
		redirectParams := u.Query()

		// Verify that the state is propagated.
		assert.Equal(t, "example-state", redirectParams.Get("state"))

		// Verify that the code contains the expected encrypted payload.
		code := redirectParams.Get("code")
		p, err := h.codeEncryptor.Decrypt(code, "https://pkce.example.com")
		require.NoError(t, err)
		assert.Equal(t, "https://pkce.example.com/callback", p.RedirectURI)
		assert.True(t, p.Expiration.After(time.Now()), "expiration should be in the future")
		assert.Equal(t, "example-nonce", p.Nonce)
		assert.Equal(t, "QTytuADJyhDFCbcVU_m4Vkdbpy36C9a-6i0Yo25m0-s", p.S256CodeChallenge)
		shBytes, err := base64.StdEncoding.DecodeString(p.SessionToken)
		require.NoError(t, err)
		var sh2 session.Handle
		require.NoError(t, proto.Unmarshal(shBytes, &sh2))
		testutil.AssertProtoEqual(t, sh, &sh2)
	})

	t.Run("duplicate scopes ok", func(t *testing.T) {
		sh := &session.Handle{
			Id: "session-id",
		}
		getSessionHandler := mockGetSessionHandle(sh, nil)
		h, err := NewHandlers(getSessionHandler, nil, exampleConfig())
		require.NoError(t, err)

		q := url.Values{
			"client_id":             {"https://pkce.example.com"},
			"nonce":                 {"example-nonce"},
			"code_challenge_method": {"S256"},
			"code_challenge":        {"QTytuADJyhDFCbcVU_m4Vkdbpy36C9a-6i0Yo25m0-s"},
			"redirect_uri":          {"https://pkce.example.com/callback"},
			"response_type":         {"code"},
			// As a concrete example, headlamp accidentally(?) passes duplicate scopes,
			// and there's nothing in RFC 6749 or OIDC core connect errata set 2
			// that disallows clients from providing this to the server
			"scope": {"openid openid"},
			"state": {"example-state"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusFound, res.StatusCode)

		location := res.Header.Get("Location")
		assert.True(t, strings.HasPrefix(location, "https://pkce.example.com/callback"))
		assert.False(t, strings.Contains(location, "error"))
	})

	t.Run("client secret", func(t *testing.T) {
		sh := &session.Handle{
			Id: "session-id",
		}
		getSessionHandler := mockGetSessionHandle(sh, nil)
		h, err := NewHandlers(getSessionHandler, nil, exampleConfig())
		require.NoError(t, err)

		q := url.Values{
			"client_id":     {"https://non-pkce.example.com"},
			"redirect_uri":  {"https://non-pkce.example.com/callback"},
			"response_type": {"code"},
			"scope":         {"openid"},
			"state":         {"abcdef"},
			// no code_challenge or code_challenge_method
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/auth?"+q.Encode(), nil)
		h.HandleAuth(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusFound, res.StatusCode)

		location := res.Header.Get("Location")
		assert.True(t, strings.HasPrefix(location, "https://non-pkce.example.com/callback"))

		u, err := url.Parse(res.Header.Get("Location"))
		require.NoError(t, err)
		redirectParams := u.Query()
		assert.Equal(t, "abcdef", redirectParams.Get("state"))
		assert.NotEmpty(t, redirectParams.Get("code"))
	})
}

func TestHandleToken(t *testing.T) {
	h, err := NewHandlers(nil, nil, exampleConfig())
	require.NoError(t, err)

	t.Run("no redirect_uri", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/token", nil)
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_request",
			"error_description": "missing redirect_uri"
		}`, string(b))
	})

	t.Run("no grant_type", func(t *testing.T) {
		q := url.Values{
			"redirect_uri": {"https://pkce.example.com/callback"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/token?"+q.Encode(), nil)
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_request",
			"error_description": "missing grant_type"
		}`, string(b))
	})

	t.Run("no code", func(t *testing.T) {
		q := url.Values{
			"redirect_uri": {"https://pkce.example.com/callback"},
			"client_id":    {"https://pkce.example.com"},
			"grant_type":   {"authorization_code"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/token?"+q.Encode(), nil)
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_request",
			"error_description": "missing code"
		}`, string(b))
	})

	t.Run("repeated parameter in request body", func(t *testing.T) {
		body := url.Values{
			"code": {"one", "two"},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_request",
			"error_description": "repeated parameter"
		}`, string(b))
	})

	t.Run("repeated parameter across query and request body", func(t *testing.T) {
		body := url.Values{
			"code": {"two"},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token?code=one", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_request",
			"error_description": "repeated parameter"
		}`, string(b))
	})

	t.Run("no client_id", func(t *testing.T) {
		q := url.Values{
			"redirect_uri": {"https://pkce.example.com/callback"},
			"grant_type":   {"authorization_code"},
			"code":         {"foobar"},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/token?"+q.Encode(), nil)
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_grant",
			"error_description": "missing client_id"
		}`, string(b))
	})

	t.Run("multiple client credentials", func(t *testing.T) {
		body := url.Values{
			"client_secret": {"explicit-secret"},
			"redirect_uri":  {"https://non-pkce.example.com/callback"},
			"grant_type":    {"authorization_code"},
			"code":          {"code"},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.SetBasicAuth("https%3A%2F%2Fnon-pkce.example.com", "explicit-secret")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_request",
			"error_description": "multiple client credentials"
		}`, string(b))
	})

	t.Run("incorrect client_secret", func(t *testing.T) {
		code := h.codeEncryptor.Encrypt(&tokens.CodePayload{
			RedirectURI:  "https://non-pkce.example.com/callback",
			Expiration:   time.Now().Add(5 * time.Minute),
			SessionToken: "foobar",
		}, "https://non-pkce.example.com")
		body := url.Values{
			"client_id":     {"https://non-pkce.example.com"},
			"client_secret": {"BOGUS"},
			"redirect_uri":  {"https://non-pkce.example.com/callback"},
			"grant_type":    {"authorization_code"},
			"code":          {code},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
		assert.Equal(t, `Basic realm="oidc"`, res.Header.Get("WWW-Authenticate"))
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_client",
			"error_description": "incorrect client_secret"
		}`, string(b))
	})

	t.Run("unsupported grant type", func(t *testing.T) {
		// The 'implicit' grant is not supported.
		body := url.Values{
			"client_id":    {"https://pkce.example.com"},
			"redirect_uri": {"https://pkce.example.com/callback"},
			"grant_type":   {"implicit"},
			"code":         {"code"},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "unsupported_grant_type",
			"error_description": "grant type implicit is not supported"
		}`, string(b))
	})

	t.Run("invalid code", func(t *testing.T) {
		body := url.Values{
			"client_id":    {"https://pkce.example.com"},
			"redirect_uri": {"https://pkce.example.com/callback"},
			"grant_type":   {"authorization_code"},
			"code":         {"BOGUS"},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_grant",
			"error_description": "invalid authorization code"
		}`, string(b))
	})

	t.Run("code expired", func(t *testing.T) {
		code := h.codeEncryptor.Encrypt(&tokens.CodePayload{
			RedirectURI:  "https://pkce.example.com/callback",
			Expiration:   time.Unix(1791411804, 0),
			SessionToken: "foobar",
		}, "https://pkce.example.com")
		body := url.Values{
			"client_id":    {"https://pkce.example.com"},
			"redirect_uri": {"https://pkce.example.com/callback"},
			"grant_type":   {"authorization_code"},
			"code":         {code},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_grant",
			"error_description": "authorization code expired at 2026-10-07 22:23:24 UTC"
		}`, string(b))
	})

	t.Run("redirect_uri mismatch", func(t *testing.T) {
		code := h.codeEncryptor.Encrypt(&tokens.CodePayload{
			RedirectURI:  "https://example.com/callback",
			Expiration:   time.Now().Add(5 * time.Minute),
			SessionToken: "foobar",
		}, "https://pkce.example.com")
		body := url.Values{
			"client_id":    {"https://pkce.example.com"},
			"redirect_uri": {"https://pkce.example.com/other-callback"},
			"grant_type":   {"authorization_code"},
			"code":         {code},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_grant",
			"error_description": "incorrect or missing redirect_uri"
		}`, string(b))
	})

	t.Run("code_verifier incorrect", func(t *testing.T) {
		code := h.codeEncryptor.Encrypt(&tokens.CodePayload{
			RedirectURI:       "https://pkce.example.com/callback",
			Expiration:        time.Now().Add(5 * time.Minute),
			S256CodeChallenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			SessionToken:      "foobar",
		}, "https://pkce.example.com")
		body := url.Values{
			"client_id":     {"https://pkce.example.com"},
			"redirect_uri":  {"https://pkce.example.com/callback"},
			"code_verifier": {"example-code-verifier"},
			"grant_type":    {"authorization_code"},
			"code":          {code},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"error": "invalid_grant",
			"error_description": "incorrect code_verifier"
		}`, string(b))
	})

	t.Run("session parse error", func(t *testing.T) {
		h, err := NewHandlers(nil, nil, exampleConfig())
		require.NoError(t, err)

		code := h.codeEncryptor.Encrypt(&tokens.CodePayload{
			RedirectURI:  "https://pkce.example.com/callback",
			Expiration:   time.Now().Add(5 * time.Minute),
			SessionToken: "foobar",
		}, "https://pkce.example.com")
		body := url.Values{
			"client_id":    {"https://pkce.example.com"},
			"redirect_uri": {"https://pkce.example.com/callback"},
			"grant_type":   {"authorization_code"},
			"code":         {code},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusInternalServerError, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{"error": "server_error"}`, string(b))
	})

	// Set up a valid session handle.
	sh := &session.Handle{
		Id: "session-id",
	}
	userData := handlers.UserInfoData{
		Session: &session.Session{
			Claims: map[string]*structpb.ListValue{
				"sub": {Values: []*structpb.Value{structpb.NewStringValue("idp-user-id")}},
				"azp": {Values: []*structpb.Value{structpb.NewStringValue("pomerium-client-id")}},
			},
			ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
		},
	}
	getUserInfoData := func(_ *http.Request, handle *session.Handle) handlers.UserInfoData {
		if proto.Equal(sh, handle) {
			return userData
		}
		return handlers.UserInfoData{}
	}
	h, err = NewHandlers(nil, getUserInfoData, exampleConfig())
	require.NoError(t, err)

	shb, err := proto.Marshal(sh)
	require.NoError(t, err)
	validSessionToken := base64.StdEncoding.EncodeToString(shb)

	// Helper method to verify a successful token response.
	verifyTokenResponse := func(t *testing.T, res *http.Response, expectedAudience string) {
		t.Helper()

		assert.Equal(t, http.StatusOK, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		var result map[string]any
		require.NoError(t, json.Unmarshal(b, &result))
		assert.Nil(t, result["error"])
		assert.GreaterOrEqual(t, result["expires_in"], float64(3000))

		// Verify that the access token can be successfully decrypted.
		accessTokenString, ok := result["access_token"].(string)
		require.True(t, ok, "expected an access_token string")
		accessToken, err := h.accessTokenEncryptor.Decrypt(accessTokenString)
		require.NoError(t, err)
		assert.Equal(t, "CgpzZXNzaW9uLWlk", accessToken)

		// Verify that the ID token is valid.
		idToken, ok := result["id_token"].(string)
		require.True(t, ok, "expected an id_token string")
		parsed, err := jwt.ParseSigned(idToken, []jose.SignatureAlgorithm{jose.RS256})
		require.NoError(t, err)
		var idTokenClaims jwt.Claims
		require.NoError(t, parsed.Claims(h.publicJWKS, &idTokenClaims))
		assert.Equal(t, "idp-user-id", idTokenClaims.Subject)
		// The issuer and audience should be updated.
		assert.Equal(t, "https://authenticate.example.com", idTokenClaims.Issuer)
		assert.Equal(t, jwt.Audience{expectedAudience}, idTokenClaims.Audience)
	}

	t.Run("ok", func(t *testing.T) {
		code := h.codeEncryptor.Encrypt(&tokens.CodePayload{
			RedirectURI:       "https://pkce.example.com/callback",
			S256CodeChallenge: "oluiRWwwc_ynHVbpB3MNDlNq1zV8-vWyT20AsK-_fj4",
			Expiration:        time.Now().Add(5 * time.Minute),
			SessionToken:      validSessionToken,
		}, "https://pkce.example.com")
		body := url.Values{
			"client_id":     {"https://pkce.example.com"},
			"redirect_uri":  {"https://pkce.example.com/callback"},
			"code_verifier": {"example-code-verifier"},
			"grant_type":    {"authorization_code"},
			"code":          {code},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		verifyTokenResponse(t, w.Result(), "https://pkce.example.com")
	})

	t.Run("client_secret_basic", func(t *testing.T) {
		code := h.codeEncryptor.Encrypt(&tokens.CodePayload{
			RedirectURI:       "https://non-pkce.example.com/callback",
			S256CodeChallenge: "oluiRWwwc_ynHVbpB3MNDlNq1zV8-vWyT20AsK-_fj4",
			Expiration:        time.Now().Add(5 * time.Minute),
			SessionToken:      validSessionToken,
		}, "https://non-pkce.example.com")
		body := url.Values{
			"redirect_uri":  {"https://non-pkce.example.com/callback"},
			"code_verifier": {"example-code-verifier"},
			"grant_type":    {"authorization_code"},
			"code":          {code},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.SetBasicAuth("https%3A%2F%2Fnon-pkce.example.com", "explicit-secret")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		verifyTokenResponse(t, w.Result(), "https://non-pkce.example.com")
	})

	t.Run("client_secret_post", func(t *testing.T) {
		code := h.codeEncryptor.Encrypt(&tokens.CodePayload{
			RedirectURI:       "https://non-pkce.example.com/callback",
			S256CodeChallenge: "oluiRWwwc_ynHVbpB3MNDlNq1zV8-vWyT20AsK-_fj4",
			Expiration:        time.Now().Add(5 * time.Minute),
			SessionToken:      validSessionToken,
		}, "https://non-pkce.example.com")
		body := url.Values{
			"client_id":     {"https://non-pkce.example.com"},
			"client_secret": {"explicit-secret"},
			"redirect_uri":  {"https://non-pkce.example.com/callback"},
			"code_verifier": {"example-code-verifier"},
			"grant_type":    {"authorization_code"},
			"code":          {code},
		}.Encode()

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.HandleToken(w, r)
		verifyTokenResponse(t, w.Result(), "https://non-pkce.example.com")
	})
}

func TestHandleUserInfo(t *testing.T) {
	t.Run("no authorization", func(t *testing.T) {
		h, err := NewHandlers(nil, nil, exampleConfig())
		require.NoError(t, err)

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
		h.HandleUserInfo(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusBadRequest, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{"error": "invalid_request"}`, string(b))
	})
	t.Run("invalid authorization format", func(t *testing.T) {
		h, err := NewHandlers(nil, nil, exampleConfig())
		require.NoError(t, err)

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
		r.Header.Set("Authorization", "Bearer !invalid!")
		h.HandleUserInfo(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{"error": "invalid_token"}`, string(b))
	})
	t.Run("invalid access token", func(t *testing.T) {
		h, err := NewHandlers(nil, nil, exampleConfig())
		require.NoError(t, err)

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
		r.Header.Set("Authorization", "Bearer !invalid!")
		h.HandleUserInfo(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{"error": "invalid_token"}`, string(b))
	})
	t.Run("missing session", func(t *testing.T) {
		sh := &session.Handle{
			Id: "session-id",
		}
		getUserInfoData := func(_ *http.Request, handle *session.Handle) handlers.UserInfoData {
			testutil.AssertProtoEqual(t, sh, handle)
			return handlers.UserInfoData{} // no session
		}
		h, err := NewHandlers(nil, getUserInfoData, exampleConfig())
		require.NoError(t, err)

		shb, err := proto.Marshal(sh)
		require.NoError(t, err)
		token := h.accessTokenEncryptor.Encrypt(base64.StdEncoding.EncodeToString(shb))

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		h.HandleUserInfo(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{"error":"invalid_token"}`, string(b))
	})
	t.Run("expired session", func(t *testing.T) {
		sh := &session.Handle{
			Id: "session-id",
		}
		userData := handlers.UserInfoData{
			Session: &session.Session{
				Claims: map[string]*structpb.ListValue{
					"sub":   {Values: []*structpb.Value{structpb.NewStringValue("idp-user-id")}},
					"email": {Values: []*structpb.Value{structpb.NewStringValue("user@example.com")}},
				},
				ExpiresAt: timestamppb.New(time.Now().Add(-5 * time.Minute)),
			},
		}
		getUserInfoData := func(_ *http.Request, handle *session.Handle) handlers.UserInfoData {
			testutil.AssertProtoEqual(t, sh, handle)
			return userData
		}
		h, err := NewHandlers(nil, getUserInfoData, exampleConfig())
		require.NoError(t, err)

		shb, err := proto.Marshal(sh)
		require.NoError(t, err)
		token := h.accessTokenEncryptor.Encrypt(base64.StdEncoding.EncodeToString(shb))

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		h.HandleUserInfo(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{"error":"invalid_token"}`, string(b))
	})

	t.Run("ok", func(t *testing.T) {
		sh := &session.Handle{
			Id: "session-id",
		}
		userData := handlers.UserInfoData{
			Session: &session.Session{
				Claims: map[string]*structpb.ListValue{
					"sub":            {Values: []*structpb.Value{structpb.NewStringValue("idp-user-id")}},
					"email":          {Values: []*structpb.Value{structpb.NewStringValue("user@example.com")}},
					"email_verified": {Values: []*structpb.Value{structpb.NewBoolValue(true)}},
					"groups": {Values: []*structpb.Value{
						structpb.NewStringValue("engineering"),
						structpb.NewStringValue("employees"),
					}},
				},
			},
		}
		getUserInfoData := func(_ *http.Request, handle *session.Handle) handlers.UserInfoData {
			testutil.AssertProtoEqual(t, sh, handle)
			return userData
		}
		h, err := NewHandlers(nil, getUserInfoData, exampleConfig())
		require.NoError(t, err)

		shb, err := proto.Marshal(sh)
		require.NoError(t, err)
		token := h.accessTokenEncryptor.Encrypt(base64.StdEncoding.EncodeToString(shb))

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/oidc/userinfo", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		h.HandleUserInfo(w, r)
		res := w.Result()
		assert.Equal(t, http.StatusOK, res.StatusCode)
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"sub": "idp-user-id",
			"email": "user@example.com",
			"email_verified": true,
			"groups": ["engineering", "employees"]
		}`, string(b))
	})
}

func TestServeJSONError(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/foo", nil)
	serveJSON(w, r, make(chan struct{}))

	b, err := io.ReadAll(w.Result().Body)
	require.NoError(t, err)
	assert.JSONEq(t, `{"error": "server_error"}`, string(b))
}

func exampleConfig() *config.Options {
	return &config.Options{
		AuthenticateURLString: "https://authenticate.example.com",
		SharedKey:             base64.StdEncoding.EncodeToString(cryptutil.NewKey()),
		Routes: []config.Policy{
			{
				From:       "https://pkce.example.com",
				To:         config.WeightedURLs{{URL: url.URL{Scheme: "http", Host: "localhost:1234"}}},
				OidcBridge: nullable.From(config.OIDCBridge{}),
			},
			{
				From: "https://non-pkce.example.com",
				To:   config.WeightedURLs{{URL: url.URL{Scheme: "http", Host: "localhost:5678"}}},
				OidcBridge: nullable.From(config.OIDCBridge{
					ClientSecret: nullable.From("explicit-secret"),
				}),
			},
		},
	}
}
