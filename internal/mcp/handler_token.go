package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/oauth21"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/opaquetoken"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/identity/manager"
)

const (
	// RefreshTokenTTL is the lifetime for MCP refresh tokens.
	// The actual validity depends on whether the upstream IdP token can still be refreshed.
	RefreshTokenTTL = 365 * 24 * time.Hour
)

// tokenEndpointRealm is the realm reported in the WWW-Authenticate challenge the
// token endpoint sends when Basic client authentication fails.
const tokenEndpointRealm = "pomerium"

// clientAuthFailedDescription is the error_description sent for every client
// authentication failure. It is deliberately uniform: telling the client apart
// from "unknown client" and "wrong secret" would let an unauthenticated caller
// enumerate registered clients.
const clientAuthFailedDescription = "client authentication failed: the client is unknown, or its credentials were rejected"

// clientAuthError is a token request that failed client authentication: the
// client is unknown, or it did not prove possession of its registered secret.
// OAuth 2.1 3.2.3.1 requires these be answered with invalid_client rather than
// invalid_request, and MCP clients treat invalid_client as the signal to discard
// a persisted dynamic client registration and register again.
//
// challengeBasic records whether the client authenticated through the
// Authorization header, which decides the status and challenge the caller
// responds with. It is captured where the credentials are read rather than
// re-derived from the request afterwards.
type clientAuthError struct {
	err error
	// description is sent to the client as error_description. It names the
	// failure without revealing whether the client exists.
	description    string
	challengeBasic bool
}

func (e *clientAuthError) Error() string { return e.err.Error() }
func (e *clientAuthError) Unwrap() error { return e.err }

// status reports the response status and WWW-Authenticate challenge this
// failure must be reported with, per OAuth 2.1 3.2.4.
func (e *clientAuthError) status() (code int, challenge string) {
	if e.challengeBasic {
		return http.StatusUnauthorized, `Basic realm="` + tokenEndpointRealm + `"`
	}
	return http.StatusBadRequest, ""
}

// errServerFault marks a token request that could not be resolved because
// Pomerium itself failed, not because anything was wrong with the request.
var errServerFault = errors.New("server fault")

// isClientIdentityError reports whether an error from getOrFetchClient means the
// client is genuinely unknown or invalid, rather than Pomerium being unable to
// find out. Only the former is a client authentication failure: a databroker
// outage or a client metadata host returning 502 would otherwise answer
// invalid_client, telling every client to discard a registration that is fine.
func isClientIdentityError(err error) bool {
	return status.Code(err) == codes.NotFound ||
		errors.Is(err, ErrClientMetadataValidation) ||
		errors.Is(err, ErrDomainNotAllowed)
}

// attemptedBasicAuth reports whether the client tried to authenticate through
// the Authorization header. A malformed Basic header is still an attempt, and
// RFC 6749 5.2 requires those be answered with a challenge too, so
// r.BasicAuth() succeeding is not the right test.
func attemptedBasicAuth(r *http.Request) bool {
	const prefix = "Basic "
	auth := r.Header.Get("Authorization")
	return len(auth) >= len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix)
}

// Token handles the /token endpoint.
func (srv *Handler) Token(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	log.Ctx(ctx).Debug().
		Str("method", r.Method).
		Str("host", r.Host).
		Str("path", r.URL.Path).
		Str("content-type", r.Header.Get("Content-Type")).
		Msg("mcp/token: request received")

	if r.Method != http.MethodPost {
		log.Ctx(ctx).Debug().Str("method", r.Method).Msg("mcp/token: rejecting non-POST method")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	req, err := srv.getTokenRequest(r)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/token: get token request failed")
		var authErr *clientAuthError
		switch {
		case errors.As(err, &authErr):
			code, challenge := authErr.status()
			if challenge != "" {
				w.Header().Set("WWW-Authenticate", challenge)
			}
			oauth21.ErrorResponseWithDescription(w, code, oauth21.InvalidClient, authErr.description)
		case errors.Is(err, errServerFault):
			oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		default:
			oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidRequest)
		}
		return
	}

	log.Ctx(ctx).Debug().
		Str("grant-type", req.GrantType).
		Str("client-id", req.GetClientId()).
		Bool("has-code", req.Code != nil).
		Bool("has-refresh-token", req.RefreshToken != nil).
		Bool("has-code-verifier", req.CodeVerifier != nil).
		Msg("mcp/token: parsed token request")

	switch req.GrantType {
	case "authorization_code":
		log.Ctx(ctx).Debug().Msg("mcp/token: handling authorization_code grant")
		srv.handleAuthorizationCodeToken(w, r, req)
	case "refresh_token":
		log.Ctx(ctx).Debug().Msg("mcp/token: handling refresh_token grant")
		srv.handleRefreshTokenGrant(w, r, req)
	default:
		log.Ctx(ctx).Error().Str("grant-type", req.GrantType).Msg("mcp/token: unsupported grant type")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.UnsupportedGrantType)
		return
	}
}

func (srv *Handler) handleAuthorizationCodeToken(w http.ResponseWriter, r *http.Request, tokenReq *oauth21proto.TokenRequest) {
	ctx := r.Context()

	log.Ctx(ctx).Debug().
		Str("client-id", tokenReq.GetClientId()).
		Msg("mcp/token/auth-code: starting authorization code exchange")

	if tokenReq.ClientId == nil {
		log.Ctx(ctx).Error().Msg("mcp/token/auth-code: missing client_id in token request")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidClient)
		return
	}
	if tokenReq.Code == nil {
		log.Ctx(ctx).Error().Msg("mcp/token/auth-code: missing code in token request")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	log.Ctx(ctx).Debug().
		Int("code-length", len(*tokenReq.Code)).
		Msg("mcp/token/auth-code: decrypting authorization code")

	code, err := opaquetoken.Open(opaquetoken.TypeAuthorization, *tokenReq.Code, srv.cipher, *tokenReq.ClientId, time.Now())
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/token/auth-code: failed to decrypt authorization code")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	log.Ctx(ctx).Debug().
		Str("auth-req-id", code.Id).
		Time("code-expires", code.ExpiresAt.AsTime()).
		Msg("mcp/token/auth-code: authorization code decrypted, fetching authorization request")

	authReq, err := srv.storage.GetAuthorizationRequest(ctx, code.Id)
	if status.Code(err) == codes.NotFound {
		log.Ctx(ctx).Error().
			Str("auth-req-id", code.Id).
			Msg("mcp/token/auth-code: authorization request not found")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}
	if err != nil {
		log.Ctx(ctx).Error().Err(err).
			Str("auth-req-id", code.Id).
			Msg("mcp/token/auth-code: failed to get authorization request")
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	log.Ctx(ctx).Debug().
		Str("auth-req-id", code.Id).
		Str("stored-client-id", authReq.ClientId).
		Str("stored-session-id", authReq.SessionId).
		Str("stored-user-id", authReq.UserId).
		Str("redirect-uri", authReq.GetRedirectUri()).
		Strs("scopes", authReq.GetScopes()).
		Msg("mcp/token/auth-code: retrieved authorization request from storage")

	if *tokenReq.ClientId != authReq.ClientId {
		log.Ctx(ctx).Error().
			Str("request-client-id", *tokenReq.ClientId).
			Str("stored-client-id", authReq.ClientId).
			Msg("mcp/token/auth-code: client ID mismatch")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	log.Ctx(ctx).Debug().
		Str("code-challenge-method", authReq.GetCodeChallengeMethod()).
		Bool("has-code-challenge", authReq.GetCodeChallenge() != "").
		Bool("has-code-verifier", tokenReq.GetCodeVerifier() != "").
		Msg("mcp/token/auth-code: verifying PKCE")

	err = CheckPKCE(authReq.GetCodeChallengeMethod(), authReq.GetCodeChallenge(), tokenReq.GetCodeVerifier())
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/token/auth-code: PKCE verification failed")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	log.Ctx(ctx).Debug().Msg("mcp/token/auth-code: PKCE verified, deleting authorization request (one-time use)")

	// The authorization server MUST return an access token only once for a given authorization code.
	// https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-12#section-4.1.3
	err = srv.storage.DeleteAuthorizationRequest(ctx, code.Id)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/token/auth-code: failed to delete authorization request")
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	if authReq.GetHost() == "" {
		log.Ctx(ctx).Info().
			Str("auth-req-id", code.Id).
			Msg("mcp/token/auth-code: authorization request is not bound to a host")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	log.Ctx(ctx).Debug().
		Str("session-id", authReq.SessionId).
		Str("user-id", authReq.UserId).
		Str("client-id", authReq.ClientId).
		Msg("mcp/token/auth-code: fetching session for token exchange")

	session, sessionRecordVersion, err := srv.storage.GetSession(ctx, authReq.SessionId)
	if status.Code(err) == codes.NotFound {
		log.Ctx(ctx).Error().
			Str("session-id", authReq.SessionId).
			Msg("mcp/token/auth-code: session not found")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}
	if err != nil {
		log.Ctx(ctx).Error().Err(err).
			Str("session-id", authReq.SessionId).
			Msg("mcp/token/auth-code: failed to get session")
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	log.Ctx(ctx).Debug().
		Str("session-id", session.Id).
		Str("user-id", session.UserId).
		Str("idp-id", session.IdpId).
		Time("issued-at", session.IssuedAt.AsTime()).
		Time("expires-at", session.ExpiresAt.AsTime()).
		Bool("has-oauth-token", session.OauthToken != nil).
		Bool("has-upstream-refresh-token", session.GetOauthToken().GetRefreshToken() != "").
		Msg("mcp/token/auth-code: session found for token exchange")

	sessionExpiresAt := session.ExpiresAt.AsTime()
	if sessionExpiresAt.Before(time.Now()) {
		log.Ctx(ctx).Error().
			Time("session-expires-at", sessionExpiresAt).
			Time("now", time.Now()).
			Msg("mcp/token/auth-code: session has already expired")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	// Create MCP refresh token record with upstream refresh token for session recreation
	refreshTokenRecord := &oauth21proto.MCPRefreshToken{
		Id:                   uuid.NewString(),
		UserId:               session.UserId,
		ClientId:             *tokenReq.ClientId,
		IdpId:                session.IdpId,
		UpstreamRefreshToken: session.GetOauthToken().GetRefreshToken(),
		IssuedAt:             timestamppb.Now(),
		ExpiresAt:            timestamppb.New(time.Now().Add(RefreshTokenTTL)),
		Scopes:               authReq.GetScopes(),
		Host:                 authReq.GetHost(),
	}

	log.Ctx(ctx).Debug().
		Str("refresh-token-id", refreshTokenRecord.Id).
		Str("user-id", refreshTokenRecord.UserId).
		Str("client-id", refreshTokenRecord.ClientId).
		Str("idp-id", refreshTokenRecord.IdpId).
		Bool("has-upstream-refresh-token", refreshTokenRecord.UpstreamRefreshToken != "").
		Time("expires-at", refreshTokenRecord.ExpiresAt.AsTime()).
		Strs("scopes", refreshTokenRecord.Scopes).
		Msg("mcp/token/auth-code: storing MCP refresh token record")

	if err := srv.storage.PutMCPRefreshToken(ctx, refreshTokenRecord); err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/token/auth-code: failed to store MCP refresh token")
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	log.Ctx(ctx).Debug().
		Str("refresh-token-id", refreshTokenRecord.Id).
		Msg("mcp/token/auth-code: MCP refresh token stored, creating token response")

	resp, err := srv.createTokenResponse(session.Id, sessionRecordVersion, sessionExpiresAt, refreshTokenRecord, authReq.GetScopes())
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/token/auth-code: failed to create token response")
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	log.Ctx(ctx).Info().
		Str("client-id", *tokenReq.ClientId).
		Str("user-id", session.UserId).
		Str("session-id", session.Id).
		Str("refresh-token-id", refreshTokenRecord.Id).
		Int64("expires-in", resp.GetExpiresIn()).
		Str("scope", resp.GetScope()).
		Msg("mcp/token/auth-code: token issued successfully")

	writeTokenResponse(w, resp)
}

func (srv *Handler) getTokenRequest(
	r *http.Request,
) (*oauth21proto.TokenRequest, error) {
	ctx := r.Context()

	tokenReq, err := oauth21.ParseTokenRequest(r)
	if err != nil {
		return nil, fmt.Errorf("failed to parse token request: %w", err)
	}

	// Whether the client presented credentials in the Authorization header,
	// captured once here so every failure below reports the same challenge.
	usedBasicAuth := attemptedBasicAuth(r)
	authFailure := func(description, format string, args ...any) error {
		return &clientAuthError{
			err:            fmt.Errorf(format, args...),
			description:    description,
			challengeBasic: usedBasicAuth,
		}
	}

	log.Ctx(ctx).Debug().
		Str("client-id", tokenReq.GetClientId()).
		Str("grant-type", tokenReq.GetGrantType()).
		Msg("mcp/token: fetching client for authentication")

	clientReg, err := srv.getOrFetchClient(ctx, tokenReq.GetClientId())
	if err != nil {
		log.Ctx(ctx).Debug().Err(err).Str("client-id", tokenReq.GetClientId()).Msg("mcp/token: failed to fetch client")
		if !isClientIdentityError(err) {
			return nil, fmt.Errorf("%w: failed to get client registration: %w", errServerFault, err)
		}
		return nil, authFailure(clientAuthFailedDescription, "failed to get client registration: %w", err)
	}

	m := clientReg.ResponseMetadata.GetTokenEndpointAuthMethod()
	log.Ctx(ctx).Debug().
		Str("auth-method", m).
		Bool("has-client-secret", clientReg.ClientSecret != nil).
		Msg("mcp/token: checking token endpoint authentication method")

	if m == rfc7591v1.TokenEndpointAuthMethodNone {
		log.Ctx(ctx).Debug().Msg("mcp/token: no client authentication required")
		return tokenReq, nil
	}

	secret := clientReg.ClientSecret
	if secret == nil {
		return nil, authFailure(clientAuthFailedDescription, "client registration does not have a client secret")
	}
	if expires := secret.ExpiresAt; expires != nil && expires.AsTime().Before(time.Now()) {
		log.Ctx(ctx).Debug().Time("secret-expires", expires.AsTime()).Msg("mcp/token: client secret has expired")
		return nil, authFailure(clientAuthFailedDescription, "client registration client secret has expired")
	}

	// ParseTokenRequest folds credentials from either transport into ClientSecret,
	// so the request itself is what says which mechanism the client actually
	// used. A client is bound to the method it registered for: holding the right
	// secret is not enough if it arrives the wrong way.
	_, _, sentBasicCredentials := r.BasicAuth()
	sentPostCredentials := r.PostForm.Get("client_secret") != ""

	// OAuth 2.1 2.4: a client must not use more than one authentication
	// mechanism. That is a malformed request rather than a bad client.
	if sentBasicCredentials && sentPostCredentials {
		return nil, fmt.Errorf("more than one client authentication mechanism was used")
	}

	// The secret is taken from the transport the client registered for, never
	// from tokenReq: ParseTokenRequest fills that through the query-aware
	// FormValue, so a query parameter could otherwise stand in for the Basic
	// password the client is supposed to prove.
	verifySecret := func(presented string) error {
		if subtle.ConstantTimeCompare([]byte(presented), []byte(secret.Value)) != 1 {
			return authFailure(clientAuthFailedDescription, "client secret mismatch")
		}
		log.Ctx(ctx).Debug().Msg("mcp/token: client secret verified")
		return nil
	}

	log.Ctx(ctx).Debug().
		Str("auth-method", m).
		Bool("sent-basic-credentials", sentBasicCredentials).
		Bool("sent-post-credentials", sentPostCredentials).
		Msg("mcp/token: verifying client authentication")

	switch m {
	case rfc7591v1.TokenEndpointAuthMethodClientSecretBasic:
		basicID, basicSecret, ok := r.BasicAuth()
		if !ok {
			return nil, authFailure(clientAuthFailedDescription,
				"client is registered for client_secret_basic but sent no Basic credentials")
		}
		// The header names the client it authenticates, so it cannot vouch for a
		// request made in another client's name.
		if basicID != tokenReq.GetClientId() {
			return nil, authFailure(clientAuthFailedDescription,
				"Basic credentials are for a different client than the request")
		}
		if err := verifySecret(basicSecret); err != nil {
			return nil, err
		}
	case rfc7591v1.TokenEndpointAuthMethodClientSecretPost:
		if !sentPostCredentials {
			return nil, authFailure(clientAuthFailedDescription,
				"client is registered for client_secret_post but sent no client_secret parameter")
		}
		if err := verifySecret(r.PostForm.Get("client_secret")); err != nil {
			return nil, err
		}
	default:
		return nil, authFailure(clientAuthFailedDescription, "unsupported token endpoint authentication method: %s", m)
	}

	return tokenReq, nil
}

func (srv *Handler) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request, tokenReq *oauth21proto.TokenRequest) {
	ctx := r.Context()

	log.Ctx(ctx).Debug().
		Str("client-id", tokenReq.GetClientId()).
		Msg("mcp/token/refresh: starting refresh token exchange")

	if tokenReq.ClientId == nil {
		log.Ctx(ctx).Error().Msg("mcp/token/refresh: missing client_id in refresh token request")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidClient)
		return
	}
	if tokenReq.RefreshToken == nil {
		log.Ctx(ctx).Error().Msg("mcp/token/refresh: missing refresh_token in token request")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	log.Ctx(ctx).Debug().
		Int("refresh-token-length", len(*tokenReq.RefreshToken)).
		Msg("mcp/token/refresh: decrypting refresh token")

	// Decrypt the refresh token to get the record ID
	refreshCode, err := srv.DecryptRefreshToken(*tokenReq.RefreshToken, *tokenReq.ClientId)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/token/refresh: failed to decrypt refresh token")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	log.Ctx(ctx).Debug().
		Str("refresh-token-id", refreshCode.Id).
		Time("refresh-token-expires", refreshCode.ExpiresAt.AsTime()).
		Msg("mcp/token/refresh: refresh token decrypted, fetching stored record")

	// Get the stored refresh token record
	refreshTokenRecord, err := srv.storage.GetMCPRefreshToken(ctx, refreshCode.Id)
	if status.Code(err) == codes.NotFound {
		log.Ctx(ctx).Error().
			Str("refresh-token-id", refreshCode.Id).
			Msg("mcp/token/refresh: refresh token record not found")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}
	if err != nil {
		log.Ctx(ctx).Error().Err(err).
			Str("refresh-token-id", refreshCode.Id).
			Msg("mcp/token/refresh: failed to get refresh token record")
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	log.Ctx(ctx).Debug().
		Str("refresh-token-id", refreshTokenRecord.Id).
		Str("stored-client-id", refreshTokenRecord.ClientId).
		Str("stored-user-id", refreshTokenRecord.UserId).
		Str("idp-id", refreshTokenRecord.IdpId).
		Bool("revoked", refreshTokenRecord.Revoked).
		Time("issued-at", refreshTokenRecord.IssuedAt.AsTime()).
		Time("expires-at", refreshTokenRecord.ExpiresAt.AsTime()).
		Bool("has-upstream-refresh-token", refreshTokenRecord.UpstreamRefreshToken != "").
		Strs("scopes", refreshTokenRecord.Scopes).
		Msg("mcp/token/refresh: retrieved refresh token record from storage")

	// Validate client ID matches
	if refreshTokenRecord.ClientId != *tokenReq.ClientId {
		log.Ctx(ctx).Error().
			Str("request-client-id", *tokenReq.ClientId).
			Str("stored-client-id", refreshTokenRecord.ClientId).
			Msg("mcp/token/refresh: client_id mismatch for refresh token")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	// Check if refresh token is revoked
	if refreshTokenRecord.Revoked {
		log.Ctx(ctx).Error().
			Str("refresh-token-id", refreshTokenRecord.Id).
			Msg("mcp/token/refresh: refresh token has been revoked")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	// Check refresh token expiration
	if refreshTokenRecord.ExpiresAt.AsTime().Before(time.Now()) {
		log.Ctx(ctx).Error().
			Str("refresh-token-id", refreshTokenRecord.Id).
			Time("expires-at", refreshTokenRecord.ExpiresAt.AsTime()).
			Time("now", time.Now()).
			Msg("mcp/token/refresh: refresh token has expired")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	if refreshTokenRecord.Host == "" {
		log.Ctx(ctx).Info().
			Str("refresh-token-id", refreshTokenRecord.Id).
			Msg("mcp/token/refresh: refresh token is not bound to a host")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	log.Ctx(ctx).Debug().
		Str("refresh-token-id", refreshTokenRecord.Id).
		Str("user-id", refreshTokenRecord.UserId).
		Msg("mcp/token/refresh: validation passed, getting or recreating session")

	// Try to get or recreate a valid session
	newSession, newSessionRecordVersion, err := srv.getOrRecreateSession(ctx, refreshTokenRecord)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).
			Str("refresh-token-id", refreshTokenRecord.Id).
			Msg("mcp/token/refresh: failed to get or recreate session")
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	log.Ctx(ctx).Debug().
		Str("new-session-id", newSession.Id).
		Str("user-id", newSession.UserId).
		Time("expires-at", newSession.ExpiresAt.AsTime()).
		Bool("has-upstream-refresh-token", newSession.GetOauthToken().GetRefreshToken() != "").
		Msg("mcp/token/refresh: session obtained, proceeding with token rotation")

	// Update the refresh token record with the new session's upstream token (if rotated)
	if newSession.GetOauthToken().GetRefreshToken() != "" {
		log.Ctx(ctx).Debug().Msg("mcp/token/refresh: updating upstream refresh token from new session")
		refreshTokenRecord.UpstreamRefreshToken = newSession.GetOauthToken().GetRefreshToken()
	}

	// Create new refresh token record (rotation)
	newRefreshTokenRecord := &oauth21proto.MCPRefreshToken{
		Id:                   uuid.NewString(),
		UserId:               refreshTokenRecord.UserId,
		ClientId:             refreshTokenRecord.ClientId,
		IdpId:                refreshTokenRecord.IdpId,
		UpstreamRefreshToken: refreshTokenRecord.UpstreamRefreshToken,
		IssuedAt:             timestamppb.Now(),
		ExpiresAt:            timestamppb.New(time.Now().Add(RefreshTokenTTL)),
		Scopes:               refreshTokenRecord.Scopes,
		Host:                 refreshTokenRecord.Host,
	}

	log.Ctx(ctx).Debug().
		Str("old-refresh-token-id", refreshTokenRecord.Id).
		Str("new-refresh-token-id", newRefreshTokenRecord.Id).
		Time("new-expires-at", newRefreshTokenRecord.ExpiresAt.AsTime()).
		Msg("mcp/token/refresh: rotating refresh token (creating new, then revoking old)")

	// Store new refresh token first, then revoke old one.
	// This order ensures that if revoking fails, the user still has a valid token.
	if err := srv.storage.PutMCPRefreshToken(ctx, newRefreshTokenRecord); err != nil {
		log.Ctx(ctx).Error().Err(err).
			Str("refresh-token-id", newRefreshTokenRecord.Id).
			Msg("mcp/token/refresh: failed to store new refresh token")
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	log.Ctx(ctx).Debug().
		Str("refresh-token-id", newRefreshTokenRecord.Id).
		Msg("mcp/token/refresh: new refresh token stored")

	refreshTokenRecord.Revoked = true
	if err := srv.storage.PutMCPRefreshToken(ctx, refreshTokenRecord); err != nil {
		// Log the error but don't fail the request - the new token is already stored
		// and the user can continue. The old token will eventually expire.
		log.Ctx(ctx).Warn().Err(err).
			Str("refresh-token-id", refreshTokenRecord.Id).
			Msg("mcp/token/refresh: failed to revoke old refresh token (new token already issued)")
	} else {
		log.Ctx(ctx).Debug().
			Str("refresh-token-id", refreshTokenRecord.Id).
			Msg("mcp/token/refresh: old refresh token revoked")
	}

	sessionExpiresAt := newSession.ExpiresAt.AsTime()
	resp, err := srv.createTokenResponse(newSession.Id, newSessionRecordVersion, sessionExpiresAt, newRefreshTokenRecord, refreshTokenRecord.Scopes)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/token/refresh: failed to create token response")
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	log.Ctx(ctx).Info().
		Str("client-id", refreshTokenRecord.ClientId).
		Str("user-id", refreshTokenRecord.UserId).
		Str("session-id", newSession.Id).
		Str("old-refresh-token-id", refreshTokenRecord.Id).
		Str("new-refresh-token-id", newRefreshTokenRecord.Id).
		Int64("expires-in", resp.GetExpiresIn()).
		Str("scope", resp.GetScope()).
		Msg("mcp/token/refresh: token refreshed successfully")

	writeTokenResponse(w, resp)
}

// getOrRecreateSession tries to get an existing valid session, or recreates it using the upstream refresh token.
func (srv *Handler) getOrRecreateSession(
	ctx context.Context,
	refreshTokenRecord *oauth21proto.MCPRefreshToken,
) (*session.Session, uint64, error) {
	log.Ctx(ctx).Debug().
		Str("user-id", refreshTokenRecord.UserId).
		Str("idp-id", refreshTokenRecord.IdpId).
		Bool("has-upstream-refresh-token", refreshTokenRecord.UpstreamRefreshToken != "").
		Msg("mcp/session: recreating session from refresh token")

	// For now, we need to create a new session since we don't track the original session ID
	// The session will be created using the upstream refresh token

	if refreshTokenRecord.UpstreamRefreshToken == "" {
		log.Ctx(ctx).Error().Msg("mcp/session: no upstream refresh token available")
		return nil, 0, fmt.Errorf("no upstream refresh token available")
	}

	// Create a new session first so we can populate it with claims from the upstream IdP
	newSessionID := uuid.NewString()
	newSession := session.Create(refreshTokenRecord.IdpId, newSessionID, refreshTokenRecord.UserId, time.Now(), srv.sessionExpiry)

	log.Ctx(ctx).Debug().
		Str("session-id", newSession.Id).
		Str("user-id", newSession.UserId).
		Str("idp-id", newSession.IdpId).
		Time("expires-at", newSession.ExpiresAt.AsTime()).
		Msg("mcp/session: created new session")

	// Refresh the upstream token to get a fresh access token and populate claims.
	// We use NewSessionUnmarshaler to capture ID token claims from the upstream IdP.
	// All failures are hard errors - no fallback behavior that could mask upstream IdP issues.
	if srv.getAuthenticator == nil {
		log.Ctx(ctx).Error().
			Str("idp-id", refreshTokenRecord.IdpId).
			Msg("mcp/session: no authenticator getter configured")
		return nil, 0, fmt.Errorf("no authenticator configured for upstream token refresh")
	}

	log.Ctx(ctx).Debug().
		Str("idp-id", refreshTokenRecord.IdpId).
		Msg("mcp/session: getting authenticator for upstream token refresh")

	authenticator, err := srv.getAuthenticator(ctx, refreshTokenRecord.IdpId)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).
			Str("idp-id", refreshTokenRecord.IdpId).
			Msg("mcp/session: failed to get authenticator for upstream token refresh")
		return nil, 0, fmt.Errorf("failed to get authenticator for IdP %q: %w", refreshTokenRecord.IdpId, err)
	}
	if authenticator == nil {
		log.Ctx(ctx).Error().
			Str("idp-id", refreshTokenRecord.IdpId).
			Msg("mcp/session: authenticator is nil")
		return nil, 0, fmt.Errorf("authenticator is nil for IdP %q", refreshTokenRecord.IdpId)
	}

	log.Ctx(ctx).Debug().Msg("mcp/session: refreshing upstream OAuth token")
	oldToken := &oauth2.Token{
		RefreshToken: refreshTokenRecord.UpstreamRefreshToken,
	}
	// Use NewSessionUnmarshaler to capture ID token claims from the upstream IdP.
	// This ensures the recreated session has the same claims as a fresh session.
	newOAuthToken, err := authenticator.Refresh(ctx, oldToken, manager.NewSessionUnmarshaler(newSession))
	if err != nil {
		log.Ctx(ctx).Error().Err(err).
			Str("idp-id", refreshTokenRecord.IdpId).
			Msg("mcp/session: failed to refresh upstream token")
		return nil, 0, fmt.Errorf("failed to refresh upstream token: %w", err)
	}

	if newOAuthToken != nil {
		log.Ctx(ctx).Debug().
			Bool("has-access-token", newOAuthToken.AccessToken != "").
			Bool("has-new-refresh-token", newOAuthToken.RefreshToken != "").
			Time("expiry", newOAuthToken.Expiry).
			Int("num-claims", len(newSession.Claims)).
			Msg("mcp/session: upstream token refreshed successfully with claims")
	}

	newSession.OauthToken = manager.ToOAuthToken(newOAuthToken)
	log.Ctx(ctx).Debug().Msg("mcp/session: attached fresh OAuth token to session")

	// Store the new session
	log.Ctx(ctx).Debug().
		Str("session-id", newSession.Id).
		Msg("mcp/session: storing new session in databroker")

	sessionRecordVersion, err := srv.storage.PutSession(ctx, newSession)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).
			Str("session-id", newSession.Id).
			Msg("mcp/session: failed to store new session")
		return nil, 0, fmt.Errorf("failed to store new session: %w", err)
	}

	log.Ctx(ctx).Debug().
		Str("session-id", newSession.Id).
		Int("num-claims", len(newSession.Claims)).
		Msg("mcp/session: session stored successfully")

	return newSession, sessionRecordVersion, nil
}

// createTokenResponse generates access and refresh tokens for a session.
func (srv *Handler) createTokenResponse(
	sessionID string,
	sessionRecordVersion uint64,
	sessionExpiresAt time.Time,
	refreshTokenRecord *oauth21proto.MCPRefreshToken,
	scopes []string,
) (*oauth21proto.TokenResponse, error) {
	accessToken, err := srv.GetHostBoundAccessToken(sessionID, sessionRecordVersion, sessionExpiresAt, refreshTokenRecord.GetHost())
	if err != nil {
		return nil, fmt.Errorf("create access token: %w", err)
	}

	// Create encrypted refresh token that references the stored record
	refreshToken, err := srv.CreateRefreshToken(refreshTokenRecord.Id, refreshTokenRecord.ClientId, refreshTokenRecord.ExpiresAt.AsTime())
	if err != nil {
		return nil, fmt.Errorf("create refresh token: %w", err)
	}

	expiresIn := time.Until(sessionExpiresAt)

	resp := &oauth21proto.TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    new(int64(expiresIn.Seconds())),
		RefreshToken: new(refreshToken),
	}

	if len(scopes) > 0 {
		resp.Scope = new(strings.Join(scopes, " "))
	}

	return resp, nil
}

// writeTokenResponse writes the token response to the HTTP response writer.
func writeTokenResponse(w http.ResponseWriter, resp *oauth21proto.TokenResponse) {
	// not using protojson.Marshal here because it emits numbers as strings,
	// which is valid, but for some reason Node.js / mcp typescript SDK doesn't like it
	data, err := json.Marshal(resp)
	if err != nil {
		log.Error().Err(err).Msg("mcp/token: failed to marshal token response")
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
