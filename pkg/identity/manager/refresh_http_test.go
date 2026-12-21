package manager

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/analytics"
	dtestutil "github.com/pomerium/pomerium/pkg/databrokerutil/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/identity/oauth"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
	"github.com/pomerium/pomerium/pkg/storage"
)

// TestRefreshHTTPClassification exercises the real oidc.Provider HTTP error
// path against an httptest OIDC server so temporary failures and definitive
// refusals are verified without mocked error types.
func TestRefreshHTTPClassification(t *testing.T) {
	t.Parallel()

	respondJSON := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}

	setup := func(
		t *testing.T,
		tokenHandler, userInfoHandler http.HandlerFunc,
	) (*Manager, databroker.DataBrokerServiceClient, *session.Session, *user.User) {
		t.Helper()

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"issuer":            srv.URL,
					"token_endpoint":    srv.URL + "/token",
					"userinfo_endpoint": srv.URL + "/userinfo",
				})
			case "/token":
				tokenHandler(w, r)
			case "/userinfo":
				userInfoHandler(w, r)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		redirectURL, err := url.Parse("https://authenticate.example.com/oauth2/callback")
		require.NoError(t, err)
		provider, err := oidc.New(t.Context(), &oauth.Options{
			ProviderURL:  srv.URL,
			RedirectURL:  redirectURL,
			ClientID:     "client-id",
			ClientSecret: "client-secret",
		})
		require.NoError(t, err)
		// Warm discovery so short-timeout subtests measure the target endpoint only.
		_, err = provider.GetProvider()
		require.NoError(t, err)

		db := dtestutil.NewTestDatabroker(t)
		now := time.Now()
		u := &user.User{Id: "user-1", Email: "alice@example.com"}
		s := &session.Session{
			Id:        "session-1",
			UserId:    u.Id,
			IssuedAt:  timestamppb.New(now),
			ExpiresAt: timestamppb.New(now.Add(time.Hour)),
			OauthToken: &session.OAuthToken{
				AccessToken:  "access-1",
				RefreshToken: "refresh-1",
				TokenType:    "Bearer",
				ExpiresAt:    timestamppb.New(now.Add(time.Minute)),
			},
		}
		_, err = databroker.Put(t.Context(), db, u)
		require.NoError(t, err)
		_, err = session.Put(t.Context(), db, s)
		require.NoError(t, err)

		mgr := New(
			analytics.New(),
			WithDataBrokerClient(db),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return provider, nil
			}),
		)
		mgr.onUpdateUser(t.Context(), u)
		mgr.onUpdateSession(t.Context(), s)
		t.Cleanup(func() {
			mgr.onDeleteAllSessions(context.Background())
			mgr.onDeleteAllUsers(context.Background())
		})
		return mgr, db, s, u
	}

	okToken := respondJSON(http.StatusOK, `{"access_token":"access-2","token_type":"Bearer","refresh_token":"refresh-2","expires_in":3600}`)
	okUserInfo := respondJSON(http.StatusOK, `{"sub":"user-1","email":"alice@example.com"}`)

	t.Run("token endpoint temporary failures keep session", func(t *testing.T) {
		t.Parallel()
		for _, code := range []int{
			http.StatusTooManyRequests,
			http.StatusInternalServerError,
			http.StatusBadGateway,
			http.StatusServiceUnavailable,
			http.StatusGatewayTimeout,
		} {
			t.Run(http.StatusText(code), func(t *testing.T) {
				t.Parallel()
				mgr, db, s, _ := setup(t, respondJSON(code, `{"error":"temporarily_unavailable"}`), okUserInfo)
				mgr.refreshSession(t.Context(), s.Id)

				got, err := session.Get(t.Context(), db, s.Id)
				require.NoError(t, err, "temporary token HTTP %d must keep session", code)
				assert.Equal(t, "access-1", got.GetOauthToken().GetAccessToken())
			})
		}
	})

	t.Run("token endpoint request timeout keeps session", func(t *testing.T) {
		t.Parallel()
		blockCh := make(chan struct{})
		var tokenCalls atomic.Int32
		mgr, db, s, _ := setup(t, func(_ http.ResponseWriter, _ *http.Request) {
			tokenCalls.Add(1)
			<-blockCh
		}, okUserInfo)
		defer close(blockCh)

		// Time out only the outbound HTTP client so t.Context() stays live
		// and a wrongful deleteSession call would actually delete the record.
		httpCtx := context.WithValue(t.Context(), oauth2.HTTPClient, &http.Client{Timeout: 50 * time.Millisecond})
		mgr.refreshSession(httpCtx, s.Id)

		assert.Positive(t, tokenCalls.Load())
		got, err := session.Get(t.Context(), db, s.Id)
		require.NoError(t, err, "timed-out token refresh must keep session")
		assert.Equal(t, "access-1", got.GetOauthToken().GetAccessToken())
	})

	t.Run("token endpoint definitive refusals delete session", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			status int
			body   string
		}{
			{"400 invalid_grant", http.StatusBadRequest, `{"error":"invalid_grant"}`},
			{"401 unauthorized", http.StatusUnauthorized, `{"error":"invalid_client"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				mgr, db, s, _ := setup(t, respondJSON(tc.status, tc.body), okUserInfo)
				mgr.refreshSession(t.Context(), s.Id)

				_, err := session.Get(t.Context(), db, s.Id)
				assert.True(t, storage.IsNotFound(err), "definitive token refusal %s must delete session, got err=%v", tc.name, err)
			})
		}
	})

	userInfoPaths := []struct {
		name string
		call func(ctx context.Context, mgr *Manager, s *session.Session, u *user.User)
	}{
		{"refreshSession", func(ctx context.Context, mgr *Manager, s *session.Session, _ *user.User) {
			mgr.refreshSession(ctx, s.Id)
		}},
		{"updateUserInfo", func(ctx context.Context, mgr *Manager, _ *session.Session, u *user.User) {
			mgr.updateUserInfo(ctx, u.Id)
		}},
	}

	t.Run("userinfo definitive refusals delete session", func(t *testing.T) {
		t.Parallel()
		for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
			for _, p := range userInfoPaths {
				t.Run(p.name+"_"+http.StatusText(code), func(t *testing.T) {
					t.Parallel()
					mgr, db, s, u := setup(t, okToken, respondJSON(code, `{"error":"invalid_token"}`))
					p.call(t.Context(), mgr, s, u)

					_, err := session.Get(t.Context(), db, s.Id)
					assert.True(t, storage.IsNotFound(err), "userinfo HTTP %d during %s must delete session, got err=%v", code, p.name, err)
				})
			}
		}
	})

	t.Run("userinfo request timeout keeps session", func(t *testing.T) {
		t.Parallel()
		for _, p := range userInfoPaths {
			t.Run(p.name, func(t *testing.T) {
				t.Parallel()
				blockCh := make(chan struct{})
				var userInfoCalls atomic.Int32
				mgr, db, s, u := setup(t, okToken, func(_ http.ResponseWriter, _ *http.Request) {
					userInfoCalls.Add(1)
					<-blockCh
				})
				defer close(blockCh)

				// Time out only the outbound HTTP client so t.Context() stays live
				// and a wrongful deleteSession call would actually delete the record.
				httpCtx := context.WithValue(t.Context(), oauth2.HTTPClient, &http.Client{Timeout: 50 * time.Millisecond})
				p.call(httpCtx, mgr, s, u)

				assert.Equal(t, int32(1), userInfoCalls.Load())
				got, err := session.Get(t.Context(), db, s.Id)
				require.NoError(t, err, "timed-out userinfo request during %s must keep session", p.name)
				assert.Equal(t, "access-1", got.GetOauthToken().GetAccessToken())
			})
		}
	})
}
