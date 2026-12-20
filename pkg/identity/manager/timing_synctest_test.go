package manager

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
	"github.com/pomerium/pomerium/pkg/storage"
)

type synctestAuthenticator struct {
	identity.Authenticator

	refreshCalls  atomic.Int32
	userInfoCalls atomic.Int32

	onRefresh  func(ctx context.Context, tok *oauth2.Token, state identity.State) (*oauth2.Token, error)
	onUserInfo func(ctx context.Context, tok *oauth2.Token, v any) error
}

func (a *synctestAuthenticator) Refresh(ctx context.Context, tok *oauth2.Token, state identity.State) (*oauth2.Token, error) {
	a.refreshCalls.Add(1)
	if a.onRefresh != nil {
		return a.onRefresh(ctx, tok, state)
	}
	return tok, nil
}

func (a *synctestAuthenticator) UpdateUserInfo(ctx context.Context, tok *oauth2.Token, v any) error {
	a.userInfoCalls.Add(1)
	if a.onUserInfo != nil {
		return a.onUserInfo(ctx, tok, v)
	}
	return nil
}

// TestManager_ExactSessionExpiryBoundary verifies refreshSession enforces the
// exact ExpiresAt deadline: valid 1ns before, deleted at the deadline.
func TestManager_ExactSessionExpiryBoundary(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		db := dtestutil.NewTestDatabroker(t)
		t0 := time.Now()
		deadline := t0.Add(10 * time.Minute)

		u := &user.User{Id: "user-exp", Email: "alice@example.com"}
		s := &session.Session{
			Id:        "sess-exp",
			UserId:    u.Id,
			IssuedAt:  timestamppb.New(t0),
			ExpiresAt: timestamppb.New(deadline),
			OauthToken: &session.OAuthToken{
				AccessToken:  "at-1",
				RefreshToken: "rt-1",
				ExpiresAt:    timestamppb.New(t0.Add(time.Hour)),
			},
		}
		_, err := databroker.Put(t.Context(), db, u)
		require.NoError(t, err)
		_, err = session.Put(t.Context(), db, s)
		require.NoError(t, err)

		auth := &synctestAuthenticator{
			onRefresh: func(_ context.Context, _ *oauth2.Token, _ identity.State) (*oauth2.Token, error) {
				return &oauth2.Token{
					AccessToken:  "at-2",
					RefreshToken: "rt-2",
					Expiry:       time.Now().Add(time.Hour),
				}, nil
			},
		}

		mgr := New(
			analytics.New(),
			WithDataBrokerClient(db),
			WithNow(time.Now),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return auth, nil
			}),
		)
		mgr.onUpdateUser(t.Context(), u)
		mgr.onUpdateSession(t.Context(), s)
		defer func() {
			mgr.onDeleteAllSessions(context.Background())
			mgr.onDeleteAllUsers(context.Background())
		}()

		// 1ns before expiry: session is still valid and refreshes cleanly.
		time.Sleep(10*time.Minute - time.Nanosecond)
		synctest.Wait()
		mgr.refreshSession(t.Context(), s.Id)

		got, err := session.Get(t.Context(), db, s.Id)
		require.NoError(t, err, "session must remain valid 1ns before ExpiresAt")
		assert.Equal(t, "at-2", got.GetOauthToken().GetAccessToken())
		assert.Equal(t, int32(1), auth.refreshCalls.Load())

		// At the exact deadline: refreshSession must delete the session without calling the IdP.
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		mgr.refreshSession(t.Context(), s.Id)

		_, err = session.Get(t.Context(), db, s.Id)
		assert.True(t, storage.IsNotFound(err), "session must be deleted at exact ExpiresAt deadline, got err=%v", err)
		assert.Equal(t, int32(1), auth.refreshCalls.Load(), "expired session must not trigger an IdP refresh")
	})
}

// TestManager_DefinitiveRefusalDeletesOnFirstAttempt verifies that a definitive
// IdP refusal deletes the session immediately at the scheduled refresh boundary
// rather than waiting for cool-off retries.
func TestManager_DefinitiveRefusalDeletesOnFirstAttempt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		db := dtestutil.NewTestDatabroker(t)
		t0 := time.Now()

		u := &user.User{Id: "user-refuse", Email: "alice@example.com"}
		s := &session.Session{
			Id:        "sess-refuse",
			UserId:    u.Id,
			IssuedAt:  timestamppb.New(t0),
			ExpiresAt: timestamppb.New(t0.Add(time.Hour)),
			OauthToken: &session.OAuthToken{
				AccessToken:  "at-1",
				RefreshToken: "rt-1",
				ExpiresAt:    timestamppb.New(t0.Add(5 * time.Minute)),
			},
		}
		_, err := databroker.Put(t.Context(), db, u)
		require.NoError(t, err)
		_, err = session.Put(t.Context(), db, s)
		require.NoError(t, err)

		auth := &synctestAuthenticator{
			onRefresh: func(_ context.Context, _ *oauth2.Token, _ identity.State) (*oauth2.Token, error) {
				return nil, errors.New("invalid_grant")
			},
		}

		mgr := New(
			analytics.New(),
			WithDataBrokerClient(db),
			WithNow(time.Now),
			WithSessionRefreshGracePeriod(1*time.Minute),
			WithSessionRefreshCoolOffDuration(10*time.Second),
			WithUpdateUserInfoInterval(time.Hour),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return auth, nil
			}),
		)
		mgr.onUpdateUser(t.Context(), u)
		mgr.onUpdateSession(t.Context(), s)
		defer func() {
			mgr.onDeleteAllSessions(context.Background())
			mgr.onDeleteAllUsers(context.Background())
		}()

		// Just before the grace-period refresh boundary (5m - 1m = 4m): no refresh yet.
		time.Sleep(4*time.Minute - time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, int32(0), auth.refreshCalls.Load())
		_, err = session.Get(t.Context(), db, s.Id)
		require.NoError(t, err)

		// At the exact refresh boundary (4m): refusal deletes the session immediately.
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, int32(1), auth.refreshCalls.Load())
		_, err = session.Get(t.Context(), db, s.Id)
		assert.True(t, storage.IsNotFound(err), "definitive refusal must delete session immediately, got err=%v", err)
	})
}

// TestManager_LongLivedTokenUserInfoInterval verifies that with a long-lived
// access token, UserInfo runs on the default 10-minute interval and updates
// the user record independently of token renewal.
func TestManager_LongLivedTokenUserInfoInterval(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		db := dtestutil.NewTestDatabroker(t)
		t0 := time.Now()

		u := &user.User{Id: "user-long", Email: "alice@example.com"}
		u.AddClaims(identity.Claims{
			"groups":     []any{"engineering", "admins"},
			"department": "engineering",
		}.Flatten())
		s := &session.Session{
			Id:        "sess-long",
			UserId:    u.Id,
			IssuedAt:  timestamppb.New(t0),
			ExpiresAt: timestamppb.New(t0.Add(14 * time.Hour)),
			OauthToken: &session.OAuthToken{
				AccessToken:  "long-lived-at",
				RefreshToken: "long-lived-rt",
				ExpiresAt:    timestamppb.New(t0.Add(2 * time.Hour)),
			},
		}
		s.AddClaims(identity.Claims{
			"groups":     []any{"engineering", "admins"},
			"department": "engineering",
		}.Flatten())
		_, err := databroker.Put(t.Context(), db, u)
		require.NoError(t, err)
		_, err = session.Put(t.Context(), db, s)
		require.NoError(t, err)

		auth := &synctestAuthenticator{
			onUserInfo: func(_ context.Context, _ *oauth2.Token, v any) error {
				return json.Unmarshal([]byte(`{
					"email": "alice@example.com",
					"groups": ["admins"],
					"department": "research"
				}`), v)
			},
		}

		mgr := New(
			analytics.New(),
			WithDataBrokerClient(db),
			WithNow(time.Now),
			// Use main's default 10-minute UserInfo interval.
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return auth, nil
			}),
		)
		mgr.onUpdateUser(t.Context(), u)
		mgr.onUpdateSession(t.Context(), s)
		defer func() {
			mgr.onDeleteAllSessions(context.Background())
			mgr.onDeleteAllUsers(context.Background())
		}()

		// Just before main's 10-minute UserInfo interval: neither UserInfo nor token refresh ran.
		time.Sleep(defaultUpdateUserInfoInterval - time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, int32(0), auth.userInfoCalls.Load())
		assert.Equal(t, int32(0), auth.refreshCalls.Load())

		// At exactly 10 minutes: UserInfo runs independently of the 2-hour token renewal.
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		assert.Equal(t, int32(1), auth.userInfoCalls.Load())
		assert.Equal(t, int32(0), auth.refreshCalls.Load(), "token must not renew yet")

		gotUser, err := user.Get(t.Context(), db, u.Id)
		require.NoError(t, err)
		assert.Equal(t, []any{"research"}, gotUser.GetClaims()["department"].AsSlice())
		assert.Equal(t, []any{"admins"}, gotUser.GetClaims()["groups"].AsSlice())
	})
}
