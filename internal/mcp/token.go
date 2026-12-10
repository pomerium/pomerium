package mcp

import (
	"errors"
	"fmt"
	"strings"
	"time"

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

// GetCrossHostAccessToken returns an access token, valid on every host, for
// the upstream of an MCP client route.
func (srv *Handler) GetCrossHostAccessToken(sessionID string, sessionExpiresAt time.Time) (string, error) {
	return srv.seal(opaquetoken.TypeCrossHostAccess, sessionID, 0, sessionExpiresAt, "")
}

// GetHostBoundAccessToken returns an access token, valid only on host, that
// carries the session's record version.
func (srv *Handler) GetHostBoundAccessToken(sessionID string, sessionRecordVersion uint64, sessionExpiresAt time.Time, host string) (string, error) {
	host, err := tokenHost(host)
	if err != nil {
		return "", err
	}
	return srv.seal(opaquetoken.TypeAccess, sessionID, sessionRecordVersion, sessionExpiresAt, host)
}

func (srv *Handler) seal(typ opaquetoken.Type, sessionID string, sessionRecordVersion uint64, sessionExpiresAt time.Time, ad string) (string, error) {
	token, err := opaquetoken.Seal(typ, sessionID, sessionExpiresAt, ad, srv.cipher, sessionRecordVersion)
	if err != nil {
		return "", err
	}
	return accessTokenPrefix + token, nil
}

func tokenHost(host string) (string, error) {
	host = strings.ToLower(canonicalHost("https", host))
	if host == "" {
		return "", errors.New("empty host")
	}
	return host, nil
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

// GetSessionIDFromAccessToken returns the session ID of an access token
// presented on host.
func (srv *Handler) GetSessionIDFromAccessToken(accessToken, host string) (string, error) {
	sessionID, _, err := srv.GetSessionAndVersionFromAccessToken(accessToken, host)
	return sessionID, err
}

// GetSessionAndVersionFromAccessToken returns the session ID and record version
// (zero if none) of an access token presented on host.
func (srv *Handler) GetSessionAndVersionFromAccessToken(accessToken, host string) (string, uint64, error) {
	host, err := tokenHost(host)
	if err != nil {
		return "", 0, err
	}
	token, now := strings.TrimPrefix(accessToken, accessTokenPrefix), time.Now()
	payload, err := opaquetoken.Open(opaquetoken.TypeAccess, token, srv.cipher, host, now)
	if err != nil {
		var crossHostErr error
		payload, crossHostErr = opaquetoken.Open(opaquetoken.TypeCrossHostAccess, token, srv.cipher, "", now)
		if crossHostErr != nil {
			return "", 0, errors.Join(err, crossHostErr)
		}
	}
	return payload.GetId(), payload.GetRecordVersion(), nil
}
