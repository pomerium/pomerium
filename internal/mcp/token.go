package mcp

import (
	"crypto/cipher"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/oauth21"
	"github.com/pomerium/pomerium/internal/opaquetoken"
)

// Type prefixes for the opaque tokens this package mints. The '_' is disjoint
// from the standard-base64 token body, so trimming an absent prefix is
// unambiguous, and bare tokens issued before prefixing still parse.
const (
	accessTokenPrefix  = "pom_mat_"
	refreshTokenPrefix = "pom_mrt_"
)

func CheckPKCE(
	codeChallengeMethod string,
	codeChallenge string,
	codeVerifier string,
) error {
	switch codeChallengeMethod {
	case "", "plain":
		if !oauth21.VerifyPKCEPlain(codeVerifier, codeChallenge) {
			return fmt.Errorf("plain: code verifier does not match code challenge")
		}
	case "S256":
		if !oauth21.VerifyPKCES256(codeVerifier, codeChallenge) {
			return fmt.Errorf("S256: code verifier does not match code challenge")
		}
	default:
		return fmt.Errorf("unsupported code challenge method: %s", codeChallengeMethod)
	}

	return nil
}

// AccessTokens seals and opens the MCP access tokens that the Handler issues.
// The authorize service uses it to read them without a Handler.
type AccessTokens struct {
	cipher cipher.AEAD
}

// NewAccessTokens creates AccessTokens keyed by the shared secret of cfg.
func NewAccessTokens(cfg *config.Config) (*AccessTokens, error) {
	c, err := getCipher(cfg)
	if err != nil {
		return nil, fmt.Errorf("get cipher: %w", err)
	}
	return &AccessTokens{cipher: c}, nil
}

// GetCrossHostAccessToken returns an access token, valid on every host, for
// the upstream of an MCP client route.
func (t AccessTokens) GetCrossHostAccessToken(sessionID string, sessionExpiresAt time.Time) (string, error) {
	return t.seal(opaquetoken.TypeCrossHostAccess, sessionID, 0, sessionExpiresAt, "")
}

// GetHostBoundAccessToken returns an access token, valid only on host, that
// carries the session's record version.
func (t AccessTokens) GetHostBoundAccessToken(sessionID string, sessionRecordVersion uint64, sessionExpiresAt time.Time, host string) (string, error) {
	host, err := tokenHost(host)
	if err != nil {
		return "", err
	}
	return t.seal(opaquetoken.TypeAccess, sessionID, sessionRecordVersion, sessionExpiresAt, host)
}

func (t AccessTokens) seal(typ opaquetoken.Type, sessionID string, sessionRecordVersion uint64, sessionExpiresAt time.Time, ad string) (string, error) {
	token, err := opaquetoken.Seal(typ, sessionID, sessionExpiresAt, ad, t.cipher, sessionRecordVersion)
	if err != nil {
		return "", err
	}
	return accessTokenPrefix + token, nil
}

// GetSessionAndVersionFromAccessToken returns the session ID and record version
// (zero if none) of an access token presented on host.
func (t AccessTokens) GetSessionAndVersionFromAccessToken(accessToken, host string) (string, uint64, error) {
	host, err := tokenHost(host)
	if err != nil {
		return "", 0, err
	}
	token, now := strings.TrimPrefix(accessToken, accessTokenPrefix), time.Now()
	payload, err := opaquetoken.Open(opaquetoken.TypeAccess, token, t.cipher, host, now)
	if err != nil {
		var crossHostErr error
		payload, crossHostErr = opaquetoken.Open(opaquetoken.TypeCrossHostAccess, token, t.cipher, "", now)
		if crossHostErr != nil {
			return "", 0, errors.Join(err, crossHostErr)
		}
	}
	return payload.GetId(), payload.GetRecordVersion(), nil
}

func tokenHost(host string) (string, error) {
	host = strings.ToLower(canonicalHost("https", host))
	if host == "" {
		return "", errors.New("empty host")
	}
	return host, nil
}

// GetHostBoundAccessToken is AccessTokens.GetHostBoundAccessToken with the
// Handler's cipher.
func (srv *Handler) GetHostBoundAccessToken(sessionID string, sessionRecordVersion uint64, sessionExpiresAt time.Time, host string) (string, error) {
	return AccessTokens{cipher: srv.cipher}.GetHostBoundAccessToken(sessionID, sessionRecordVersion, sessionExpiresAt, host)
}

// CreateRefreshToken creates a refresh token for a given session and client.
func (srv *Handler) CreateRefreshToken(sessionID string, clientID string, expiresAt time.Time) (string, error) {
	token, err := opaquetoken.Seal(opaquetoken.TypeRefresh, sessionID, expiresAt, clientID, srv.cipher, 0)
	if err != nil {
		return "", err
	}
	return refreshTokenPrefix + token, nil
}

// DecryptRefreshToken decrypts and validates a refresh token.
func (srv *Handler) DecryptRefreshToken(refreshToken string, clientID string) (*opaquetoken.Payload, error) {
	return opaquetoken.Open(opaquetoken.TypeRefresh, strings.TrimPrefix(refreshToken, refreshTokenPrefix), srv.cipher, clientID, time.Now())
}

// GetSessionAndVersionFromAccessToken is
// AccessTokens.GetSessionAndVersionFromAccessToken with the Handler's cipher.
func (srv *Handler) GetSessionAndVersionFromAccessToken(accessToken, host string) (string, uint64, error) {
	return AccessTokens{cipher: srv.cipher}.GetSessionAndVersionFromAccessToken(accessToken, host)
}
