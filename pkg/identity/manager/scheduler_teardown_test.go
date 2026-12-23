package manager

import (
	"context"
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
)

type countingAuthenticator struct {
	identity.Authenticator

	refreshCalls  atomic.Int32
	userInfoCalls atomic.Int32
}

func (a *countingAuthenticator) Refresh(_ context.Context, tok *oauth2.Token, _ identity.State) (*oauth2.Token, error) {
	a.refreshCalls.Add(1)
	return &oauth2.Token{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, TokenType: "Bearer", Expiry: time.Now().Add(40 * time.Millisecond)}, nil
}

func (a *countingAuthenticator) UpdateUserInfo(_ context.Context, _ *oauth2.Token, _ any) error {
	a.userInfoCalls.Add(1)
	return nil
}

// TestRunLeased_StopsSchedulersOnExit verifies that returning from RunLeased
// stops and cleans up both session-refresh and user-info schedulers so no
// scheduler keeps firing after the lease ends, and that a subsequent lease
// acquisition resumes cleanly.
func TestRunLeased_StopsSchedulersOnExit(t *testing.T) {
	t.Parallel()

	db := dtestutil.NewTestDatabroker(t)
	u := &user.User{Id: "user-teardown", Email: "alice@example.com"}
	_, err := databroker.Put(t.Context(), db, u)
	require.NoError(t, err)
	putSess := func(id string, tokTTL time.Duration) {
		now := time.Now()
		_, err := session.Put(t.Context(), db, &session.Session{
			Id:        id,
			UserId:    u.Id,
			IssuedAt:  timestamppb.New(now),
			ExpiresAt: timestamppb.New(now.Add(time.Hour)),
			OauthToken: &session.OAuthToken{
				AccessToken:  "at",
				RefreshToken: "rt",
				TokenType:    "Bearer",
				ExpiresAt:    timestamppb.New(now.Add(tokTTL)),
			},
		})
		require.NoError(t, err)
	}
	putSess("sess-teardown", 40*time.Millisecond)

	auth := &countingAuthenticator{}
	mgr := New(
		analytics.New(),
		WithDataBrokerClient(db),
		WithSessionRefreshGracePeriod(10*time.Millisecond),
		WithSessionRefreshCoolOffDuration(20*time.Millisecond),
		WithUpdateUserInfoInterval(20*time.Millisecond),
		WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }),
	)

	for cycle := range 2 {
		leaseCtx, cancelLease := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- mgr.RunLeased(leaseCtx) }()

		// Wait until both schedulers have fired at least once during the lease.
		startRefresh, startUserInfo := auth.refreshCalls.Load(), auth.userInfoCalls.Load()
		require.Eventually(t, func() bool {
			return auth.refreshCalls.Load() > startRefresh && auth.userInfoCalls.Load() > startUserInfo
		}, 5*time.Second, 10*time.Millisecond, "schedulers did not fire while holding lease")

		// Arm a session whose refresh timer is due shortly after lease exit.
		pendingID := "sess-pending-" + string(rune('1'+cycle))
		putSess(pendingID, 70*time.Millisecond)
		require.Eventually(t, func() bool {
			mgr.mu.Lock()
			_, ok := mgr.refreshSessionSchedulers[pendingID]
			mgr.mu.Unlock()
			return ok
		}, 5*time.Second, 5*time.Millisecond, "pending session scheduler was not registered")

		cancelLease()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("RunLeased did not return after lease cancellation")
		}

		mgr.mu.Lock()
		refreshLen, userInfoLen := len(mgr.refreshSessionSchedulers), len(mgr.updateUserInfoSchedulers)
		mgr.mu.Unlock()
		assert.Zero(t, refreshLen, "session refresh schedulers must be removed when RunLeased returns")
		assert.Zero(t, userInfoLen, "user info schedulers must be removed when RunLeased returns")

		afterRefresh, afterUserInfo := auth.refreshCalls.Load(), auth.userInfoCalls.Load()
		time.Sleep(120 * time.Millisecond)
		assert.Equal(t, afterRefresh, auth.refreshCalls.Load(), "session refresh scheduler must not fire after RunLeased returns")
		assert.Equal(t, afterUserInfo, auth.userInfoCalls.Load(), "user info scheduler must not fire after RunLeased returns")
	}
}
