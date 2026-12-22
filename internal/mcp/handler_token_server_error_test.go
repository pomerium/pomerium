package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/opaquetoken"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
)

// faultyTokenStorage injects failures into the storage calls the token
// endpoint makes, standing in for an unreachable databroker.
type faultyTokenStorage struct {
	HandlerStorage
	getAuthorizationRequestErr    error
	deleteAuthorizationRequestErr error
	getSessionErr                 error
	getSession                    func(*session.Session) *session.Session
	putMCPRefreshTokenErr         error
	getMCPRefreshTokenErr         error
}

func (s *faultyTokenStorage) GetAuthorizationRequest(ctx context.Context, id string) (*oauth21proto.AuthorizationRequest, error) {
	if s.getAuthorizationRequestErr != nil {
		return nil, s.getAuthorizationRequestErr
	}
	return s.HandlerStorage.GetAuthorizationRequest(ctx, id)
}

func (s *faultyTokenStorage) GetAuthorizationRequestVersioned(ctx context.Context, id string) (*oauth21proto.AuthorizationRequest, string, error) {
	if s.getAuthorizationRequestErr != nil {
		return nil, "", s.getAuthorizationRequestErr
	}
	return s.HandlerStorage.GetAuthorizationRequestVersioned(ctx, id)
}

func (s *faultyTokenStorage) DeleteAuthorizationRequest(ctx context.Context, id string) error {
	if s.deleteAuthorizationRequestErr != nil {
		return s.deleteAuthorizationRequestErr
	}
	return s.HandlerStorage.DeleteAuthorizationRequest(ctx, id)
}

func (s *faultyTokenStorage) DeleteAuthorizationRequestIfMatch(ctx context.Context, id, version string) error {
	if s.deleteAuthorizationRequestErr != nil {
		return s.deleteAuthorizationRequestErr
	}
	return s.HandlerStorage.DeleteAuthorizationRequestIfMatch(ctx, id, version)
}

func (s *faultyTokenStorage) GetSession(ctx context.Context, id string) (*session.Session, uint64, error) {
	if s.getSessionErr != nil {
		return nil, 0, s.getSessionErr
	}
	sess, version, err := s.HandlerStorage.GetSession(ctx, id)
	if err == nil && s.getSession != nil {
		sess = s.getSession(sess)
	}
	return sess, version, err
}

func (s *faultyTokenStorage) PutMCPRefreshToken(ctx context.Context, token *oauth21proto.MCPRefreshToken) error {
	if s.putMCPRefreshTokenErr != nil {
		return s.putMCPRefreshTokenErr
	}
	return s.HandlerStorage.PutMCPRefreshToken(ctx, token)
}

func (s *faultyTokenStorage) PutMCPRefreshTokenIfMatch(ctx context.Context, token *oauth21proto.MCPRefreshToken, version string) error {
	if s.putMCPRefreshTokenErr != nil {
		return s.putMCPRefreshTokenErr
	}
	return s.HandlerStorage.PutMCPRefreshTokenIfMatch(ctx, token, version)
}

func (s *faultyTokenStorage) GetMCPRefreshToken(ctx context.Context, id string) (*oauth21proto.MCPRefreshToken, error) {
	if s.getMCPRefreshTokenErr != nil {
		return nil, s.getMCPRefreshTokenErr
	}
	return s.HandlerStorage.GetMCPRefreshToken(ctx, id)
}

func (s *faultyTokenStorage) GetMCPRefreshTokenVersioned(ctx context.Context, id string) (*oauth21proto.MCPRefreshToken, string, error) {
	if s.getMCPRefreshTokenErr != nil {
		return nil, "", s.getMCPRefreshTokenErr
	}
	return s.HandlerStorage.GetMCPRefreshTokenVersioned(ctx, id)
}

// assertServerError checks that w carries an RFC 6749 5.2 error response with
// the server_error code, so a client can tell a server fault from a bad grant.
func assertServerError(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "body: %s", w.Body.String())
	assert.Equal(t, "server_error", body["error"])
}

func TestTokenAuthorizationCodeServerErrors(t *testing.T) {
	ctx := context.Background()
	storageErr := status.Error(codes.Unavailable, "connection refused")

	for _, tc := range []struct {
		name    string
		storage func(HandlerStorage) HandlerStorage
	}{
		{
			name: "get authorization request fails",
			storage: func(base HandlerStorage) HandlerStorage {
				return &faultyTokenStorage{HandlerStorage: base, getAuthorizationRequestErr: storageErr}
			},
		},
		{
			name: "delete authorization request fails",
			storage: func(base HandlerStorage) HandlerStorage {
				return &faultyTokenStorage{HandlerStorage: base, deleteAuthorizationRequestErr: storageErr}
			},
		},
		{
			name: "get session fails",
			storage: func(base HandlerStorage) HandlerStorage {
				return &faultyTokenStorage{HandlerStorage: base, getSessionErr: storageErr}
			},
		},
		{
			name: "store refresh token fails",
			storage: func(base HandlerStorage) HandlerStorage {
				return &faultyTokenStorage{HandlerStorage: base, putMCPRefreshTokenErr: storageErr}
			},
		},
		{
			// A session record without an id cannot be sealed into an
			// access token, so minting fails after everything else passed.
			name: "minting access token fails",
			storage: func(base HandlerStorage) HandlerStorage {
				return &faultyTokenStorage{HandlerStorage: base, getSession: func(s *session.Session) *session.Session {
					s.Id = ""
					return s
				}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := setupTestDatabroker(ctx, t)
			testCipher, err := cryptutil.NewAEADCipher(cryptutil.NewKey())
			require.NoError(t, err)

			clientID, err := base.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
				ResponseMetadata: &rfc7591v1.Metadata{TokenEndpointAuthMethod: new("none")},
			})
			require.NoError(t, err)

			testSession := session.Create("test-idp", "test-session-id", "test-user-id", time.Now(), 24*time.Hour)
			_, err = base.PutSession(ctx, testSession)
			require.NoError(t, err)

			codeVerifier := "test-code-verifier-that-is-long-enough-for-pkce"
			authReqID, err := base.CreateAuthorizationRequest(ctx, &oauth21proto.AuthorizationRequest{
				ClientId:            clientID,
				SessionId:           testSession.Id,
				CodeChallenge:       new(computeS256Challenge(codeVerifier)),
				CodeChallengeMethod: new("S256"),
			})
			require.NoError(t, err)
			authCode, err := opaquetoken.Seal(opaquetoken.TypeAuthorization, authReqID, time.Now().Add(time.Hour), clientID, testCipher, 0)
			require.NoError(t, err)

			srv := &Handler{cipher: testCipher, storage: tc.storage(base)}

			form := url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {authCode},
				"client_id":     {clientID},
				"code_verifier": {codeVerifier},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/token", strings.NewReader(form.Encode()))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			w := httptest.NewRecorder()
			srv.Token(w, req)

			assertServerError(t, w)
		})
	}
}

func TestTokenRefreshServerErrors(t *testing.T) {
	ctx := context.Background()
	base := setupTestDatabroker(ctx, t)
	testCipher, err := cryptutil.NewAEADCipher(cryptutil.NewKey())
	require.NoError(t, err)

	clientID, err := base.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
		ResponseMetadata: &rfc7591v1.Metadata{TokenEndpointAuthMethod: new("none")},
	})
	require.NoError(t, err)

	srv := &Handler{
		cipher:  testCipher,
		storage: &faultyTokenStorage{HandlerStorage: base, getMCPRefreshTokenErr: errors.New("simulated storage failure")},
	}
	refreshToken, err := srv.CreateRefreshToken("refresh-token-id", clientID, timestamppb.New(time.Now().Add(time.Hour)).AsTime())
	require.NoError(t, err)

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	srv.Token(w, req)

	assertServerError(t, w)
}
