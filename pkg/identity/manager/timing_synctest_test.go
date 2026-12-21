package manager

import (
	"context"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/storage"
)

// TestManager_ExactSessionExpiryBoundary verifies refreshSession enforces the
// exact ExpiresAt deadline: valid 1ns before, deleted at the deadline.
func TestManager_ExactSessionExpiryBoundary(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		u, s := newTestSession(time.Now(), 10*time.Minute, time.Hour)
		auth := &stubAuthenticator{
			onRefresh: func(context.Context, *oauth2.Token, identity.State) (*oauth2.Token, error) {
				return &oauth2.Token{AccessToken: "at-2", RefreshToken: "rt-2", Expiry: time.Now().Add(time.Hour)}, nil
			},
		}
		mgr, db, stop := seedManager(t, u, s, auth, WithNow(time.Now))
		defer stop()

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

// TestManager_LongLivedTokenUserInfoInterval verifies that with a long-lived
// access token, UserInfo runs on the default 10-minute interval and updates
// the user record independently of token renewal.
func TestManager_LongLivedTokenUserInfoInterval(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		initialClaims := identity.Claims{"groups": []any{"engineering", "admins"}, "department": "engineering"}.Flatten()
		u, s := newTestSession(time.Now(), 14*time.Hour, 2*time.Hour)
		u.AddClaims(initialClaims)
		s.AddClaims(initialClaims)
		auth := &stubAuthenticator{
			onUserInfo: func(_ context.Context, _ *oauth2.Token, v any) error {
				return json.Unmarshal([]byte(`{"email":"alice@example.com","groups":["admins"],"department":"research"}`), v)
			},
		}
		_, db, stop := seedManager(t, u, s, auth, WithNow(time.Now))
		defer stop()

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
