package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/types/known/timestamppb"

	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/opaquetoken"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/identity"
	identitystate "github.com/pomerium/pomerium/pkg/identity/identity"
)

func TestConcurrentAuthorizationCodeRedemptionSingleUse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	storage := setupTestDatabroker(ctx, t)

	testCipher, err := cryptutil.NewAEADCipher(cryptutil.NewKey())
	require.NoError(t, err)

	clientID, err := storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
		ResponseMetadata: &rfc7591v1.Metadata{TokenEndpointAuthMethod: new("none")},
	})
	require.NoError(t, err)

	sess := session.Create("idp-1", "sess-cas-code", "user-1", time.Now(), time.Hour)
	_, err = storage.PutSession(ctx, sess)
	require.NoError(t, err)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	authReqID, err := storage.CreateAuthorizationRequest(ctx, &oauth21proto.AuthorizationRequest{
		ClientId:            clientID,
		SessionId:           sess.Id,
		UserId:              sess.UserId,
		CodeChallenge:       new(computeS256Challenge(verifier)),
		CodeChallengeMethod: new("S256"),
	})
	require.NoError(t, err)

	srv := &Handler{cipher: testCipher, storage: storage, sessionExpiry: time.Hour}
	codeStr, err := opaquetoken.Seal(opaquetoken.TypeAuthorization, authReqID, time.Now().Add(time.Minute), clientID, testCipher, 0)
	require.NoError(t, err)

	const workers = 16
	start := make(chan struct{})
	var okCount, badCount atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			form := url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {codeStr},
				"client_id":     {clientID},
				"code_verifier": {verifier},
			}
			req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			srv.Token(w, req)
			switch w.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusBadRequest:
				badCount.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", w.Code, w.Body.String())
			}
		})
	}
	close(start)
	wg.Wait()

	assert.Equal(t, int32(1), okCount.Load(), "authorization code must be redeemed at most once")
	assert.Equal(t, int32(workers-1), badCount.Load(), "concurrent replays must fail with 400 invalid_grant")
}

func TestConcurrentMCPRefreshTokenRotationSingleUse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	storage := setupTestDatabroker(ctx, t)

	testCipher, err := cryptutil.NewAEADCipher(cryptutil.NewKey())
	require.NoError(t, err)

	clientID, err := storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
		ResponseMetadata: &rfc7591v1.Metadata{TokenEndpointAuthMethod: new("none")},
	})
	require.NoError(t, err)

	mockAuth := &mockAuthenticator{
		refreshFunc: func(_ context.Context, _ *oauth2.Token, _ identitystate.State) (*oauth2.Token, error) {
			return &oauth2.Token{
				AccessToken:  "fresh-at",
				RefreshToken: "fresh-rt",
				TokenType:    "Bearer",
				Expiry:       time.Now().Add(time.Hour),
			}, nil
		},
	}
	srv := &Handler{
		cipher:        testCipher,
		storage:       storage,
		sessionExpiry: time.Hour,
		getAuthenticator: func(_ context.Context, _ string) (identity.Authenticator, error) {
			return mockAuth, nil
		},
	}

	rec := &oauth21proto.MCPRefreshToken{
		Id:                   "rt-cas-single-use",
		UserId:               "user-1",
		ClientId:             clientID,
		IdpId:                "idp-1",
		UpstreamRefreshToken: "up-rt",
		IssuedAt:             timestamppb.Now(),
		ExpiresAt:            timestamppb.New(time.Now().Add(RefreshTokenTTL)),
		Scopes:               []string{"openid"},
	}
	require.NoError(t, storage.PutMCPRefreshToken(ctx, rec))
	tok, err := srv.CreateRefreshToken(rec.Id, clientID, rec.ExpiresAt.AsTime())
	require.NoError(t, err)

	const workers = 16
	start := make(chan struct{})
	var okCount, badCount atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			form := url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {tok},
				"client_id":     {clientID},
			}
			req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			srv.Token(w, req)
			switch w.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusBadRequest:
				badCount.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", w.Code, w.Body.String())
			}
		})
	}
	close(start)
	wg.Wait()

	assert.Equal(t, int32(1), okCount.Load(), "MCP refresh token must rotate at most once")
	assert.Equal(t, int32(workers-1), badCount.Load(), "concurrent rotations must fail with 400 invalid_grant")
}
