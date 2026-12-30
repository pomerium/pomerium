package authenticate

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/pomerium/pomerium/internal/log"
)

const (
	csrfTokenLength   = 32
	csrfTimestampSize = 8
	csrfCookieMaxAge  = 12 * time.Hour
	csrfClockSkew     = 5 * time.Minute
)

var errNoCSRFCookie = errors.New("no CSRF cookie")

type csrfCookieValidation struct {
	authKey  []byte
	name     string
	sameSite http.SameSite
	now      func() time.Time
}

func newCSRFCookieValidation(
	authKey []byte, name string, sameSite http.SameSite,
) *csrfCookieValidation {
	return &csrfCookieValidation{
		authKey:  authKey,
		name:     name,
		sameSite: sameSite,
		now:      time.Now,
	}
}

func (c *csrfCookieValidation) computeMAC(payload []byte) []byte {
	mac := hmac.New(sha256.New, c.authKey)
	_, _ = mac.Write([]byte(c.name))
	_, _ = mac.Write([]byte{'|'})
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

// encode formats a CSRF cookie value as base64url(payload || mac), where
// payload is an 8-byte big-endian Unix timestamp followed by the raw token,
// and mac is HMAC-SHA256(authKey, name || "|" || payload).
func (c *csrfCookieValidation) encode(token []byte) string {
	payload := make([]byte, csrfTimestampSize+len(token), csrfTimestampSize+len(token)+sha256.Size)
	binary.BigEndian.PutUint64(payload[:csrfTimestampSize], uint64(c.now().Unix()))
	copy(payload[csrfTimestampSize:], token)
	mac := c.computeMAC(payload)
	return base64.RawURLEncoding.EncodeToString(append(payload, mac...))
}

func (c *csrfCookieValidation) decode(value string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %w", err)
	}
	if len(raw) < csrfTimestampSize+sha256.Size {
		return nil, errors.New("cookie value too short")
	}

	payload := raw[:len(raw)-sha256.Size]
	mac := raw[len(raw)-sha256.Size:]
	if !hmac.Equal(mac, c.computeMAC(payload)) {
		return nil, errors.New("invalid cookie MAC")
	}

	ts := int64(binary.BigEndian.Uint64(payload[:csrfTimestampSize]))
	now := c.now().Unix()
	if now-ts > int64(csrfCookieMaxAge/time.Second) {
		return nil, errors.New("cookie expired")
	}
	if ts-now > int64(csrfClockSkew/time.Second) {
		return nil, errors.New("cookie timestamp is in the future")
	}

	return payload[csrfTimestampSize:], nil
}

// getTokenFromCookie returns the CSRF token stored in the cookie.
// It returns errNoCSRFCookie if the cookie is absent, or another error if the
// cookie cannot be decoded or has an unexpected length.
func (c *csrfCookieValidation) getTokenFromCookie(r *http.Request) ([]byte, error) {
	cookie, err := r.Cookie(c.name)
	if err != nil {
		return nil, errNoCSRFCookie
	}

	// TODO: check cookie is not just about to expire?

	token, err := c.decode(cookie.Value)
	if err != nil {
		return nil, err
	}

	if len(token) != csrfTokenLength {
		return nil, fmt.Errorf("unexpected length (want %d, got %d)", csrfTokenLength, len(token))
	}

	return token, nil
}

func (c *csrfCookieValidation) setNewCookie(w http.ResponseWriter, token []byte) {
	cookie := &http.Cookie{
		Name:     c.name,
		Value:    c.encode(token),
		MaxAge:   int(csrfCookieMaxAge / time.Second),
		HttpOnly: true,
		Secure:   true,
		SameSite: c.sameSite,
		Path:     "/",
		Expires:  c.now().Add(csrfCookieMaxAge),
	}
	http.SetCookie(w, cookie)
}

// EnsureCookieSet will set a CSRF cookie on the response if one is not already
// present on the request, and return the new or existing CSRF token (base64-encoded).
func (c *csrfCookieValidation) EnsureCookieSet(w http.ResponseWriter, r *http.Request) string {
	token, err := c.getTokenFromCookie(r)
	if err != nil {
		if !errors.Is(err, errNoCSRFCookie) {
			log.Ctx(r.Context()).Info().Err(err).Msg("malformed CSRF token")
		}

		token = make([]byte, csrfTokenLength)
		_, _ = rand.Read(token) // as of Go 1.24.0 this cannot return an error

		c.setNewCookie(w, token)
	}

	return base64.StdEncoding.EncodeToString(token)
}

func (c *csrfCookieValidation) ValidateToken(r *http.Request, expected string) error {
	decoded, err := base64.StdEncoding.DecodeString(expected)
	if err != nil {
		return err
	}
	token, err := c.getTokenFromCookie(r)
	if err != nil {
		return err
	} else if subtle.ConstantTimeCompare(token, decoded) != 1 {
		return errors.New("invalid CSRF token")
	}
	return nil
}
