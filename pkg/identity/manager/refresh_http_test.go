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

	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/grpcutil"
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
	okToken := respondJSON(http.StatusOK, `{"access_token":"access-2","token_type":"Bearer","refresh_token":"refresh-2","expires_in":3600}`)
	okUserInfo := respondJSON(http.StatusOK, `{"sub":"user-1","email":"alice@example.com"}`)

	callRefresh := func(ctx context.Context, mgr *Manager, s *session.Session, _ *user.User) {
		mgr.refreshSession(ctx, s.Id)
	}
	callUserInfo := func(ctx context.Context, mgr *Manager, _ *session.Session, u *user.User) {
		mgr.updateUserInfo(ctx, u.Id)
	}

	type testCase struct {
		name       string
		tokenH     http.HandlerFunc
		userInfoH  http.HandlerFunc
		call       func(context.Context, *Manager, *session.Session, *user.User)
		stallToken bool
		stallUI    bool
		rotated    bool
		wantDelete bool
	}

	cases := []testCase{
		{name: "token 400 invalid_grant", tokenH: respondJSON(http.StatusBadRequest, `{"error":"invalid_grant"}`), userInfoH: okUserInfo, call: callRefresh, wantDelete: true},
		{name: "token 401 unauthorized", tokenH: respondJSON(http.StatusUnauthorized, `{"error":"invalid_client"}`), userInfoH: okUserInfo, call: callRefresh, wantDelete: true},
		{name: "token timeout", userInfoH: okUserInfo, call: callRefresh, stallToken: true},
		{name: "userinfo timeout/refreshSession", tokenH: okToken, call: callRefresh, stallUI: true, rotated: true},
		{name: "userinfo timeout/updateUserInfo", tokenH: okToken, call: callUserInfo, stallUI: true},
	}
	for _, code := range []int{
		http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout,
	} {
		cases = append(cases, testCase{
			name: "token " + http.StatusText(code), tokenH: respondJSON(code, `{"error":"temporarily_unavailable"}`),
			userInfoH: okUserInfo, call: callRefresh,
		})
		h := respondJSON(code, `{"error":"temporarily_unavailable"}`)
		cases = append(cases,
			testCase{name: "userinfo refreshSession " + http.StatusText(code), tokenH: okToken, userInfoH: h, call: callRefresh, rotated: true},
			testCase{name: "userinfo updateUserInfo " + http.StatusText(code), tokenH: okToken, userInfoH: h, call: callUserInfo},
		)
	}
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		h := respondJSON(code, `{"error":"invalid_token"}`)
		cases = append(cases,
			testCase{name: "userinfo refreshSession " + http.StatusText(code), tokenH: okToken, userInfoH: h, call: callRefresh, wantDelete: true},
			testCase{name: "userinfo updateUserInfo " + http.StatusText(code), tokenH: okToken, userInfoH: h, call: callUserInfo, wantDelete: true},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			blockCh := make(chan struct{})
			defer close(blockCh)
			var stallCalls atomic.Int32
			stall := func(http.ResponseWriter, *http.Request) {
				stallCalls.Add(1)
				<-blockCh
			}
			tokenH, userInfoH := tc.tokenH, tc.userInfoH
			if tc.stallToken {
				tokenH = stall
			}
			if tc.stallUI {
				userInfoH = stall
			}

			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"issuer": srv.URL, "token_endpoint": srv.URL + "/token", "userinfo_endpoint": srv.URL + "/userinfo",
					})
				case "/token":
					tokenH(w, r)
				case "/userinfo":
					userInfoH(w, r)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)

			redirectURL, err := url.Parse("https://authenticate.example.com/oauth2/callback")
			require.NoError(t, err)
			provider, err := oidc.New(t.Context(), &oauth.Options{
				ProviderURL: srv.URL, RedirectURL: redirectURL, ClientID: "client-id", ClientSecret: "client-secret",
			})
			require.NoError(t, err)
			_, err = provider.GetProvider() // Warm discovery before short-timeout calls.
			require.NoError(t, err)

			u, s := newTestSession(time.Now(), time.Hour, time.Minute)
			mgr, db, stop := seedManager(t, u, s, provider)
			t.Cleanup(stop)

			ctx := t.Context()
			if tc.stallToken || tc.stallUI {
				// Time out only the outbound HTTP client so t.Context() stays live
				// and a wrongful deleteSession call would actually delete the record.
				ctx = context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: 50 * time.Millisecond})
			}
			tc.call(ctx, mgr, s, u)

			if tc.stallToken {
				assert.Positive(t, stallCalls.Load())
			}
			if tc.stallUI {
				assert.Equal(t, int32(1), stallCalls.Load())
			}
			got, err := session.Get(t.Context(), db, s.Id)
			if tc.wantDelete {
				assert.True(t, storage.IsNotFound(err), "expected session deletion, got err=%v", err)
			} else {
				require.NoError(t, err, "temporary failure must keep session")
				if tc.rotated {
					assert.Equal(t, "access-2", got.GetOauthToken().GetAccessToken())
					assert.Equal(t, "refresh-2", got.GetOauthToken().GetRefreshToken())
					return
				}
				assert.Equal(t, "access-1", got.GetOauthToken().GetAccessToken())
				sessPuts, sessMasks := db.recordWrites(grpcutil.GetTypeURL(new(session.Session)))
				assert.Zero(t, sessPuts, "temporary failure must not write session")
				assert.Empty(t, sessMasks, "temporary failure must not patch session")
			}
		})
	}
}
