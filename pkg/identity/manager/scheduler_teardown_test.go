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
	return &oauth2.Token{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(40 * time.Millisecond),
	}, nil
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
	now := time.Now()
	u := &user.User{Id: "user-teardown", Email: "alice@example.com"}
	// sess-teardown refreshes quickly while the lease is active; sess-pending has
	// a scheduled refresh due shortly after the lease ends, proving an armed
	// refresh timer does not fire after RunLeased returns.
	sActive := &session.Session{
		Id:        "sess-teardown",
		UserId:    u.Id,
		IssuedAt:  timestamppb.New(now),
		ExpiresAt: timestamppb.New(now.Add(time.Hour)),
		OauthToken: &session.OAuthToken{
			AccessToken:  "at-1",
			RefreshToken: "rt-1",
			TokenType:    "Bearer",
			ExpiresAt:    timestamppb.New(now.Add(40 * time.Millisecond)),
		},
	}
	_, err := databroker.Put(t.Context(), db, u)
	require.NoError(t, err)
	_, err = session.Put(t.Context(), db, sActive)
	require.NoError(t, err)

	auth := &countingAuthenticator{}
	mgr := New(
		analytics.New(),
		WithDataBrokerClient(db),
		WithSessionRefreshGracePeriod(10*time.Millisecond),
		WithSessionRefreshCoolOffDuration(20*time.Millisecond),
		WithUpdateUserInfoInterval(20*time.Millisecond),
		WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
			return auth, nil
		}),
	)

	runOnce := func(cycle int) {
		leaseCtx, cancelLease := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- mgr.RunLeased(leaseCtx) }()

		// Wait until both schedulers have fired at least once during the lease.
		startRefresh := auth.refreshCalls.Load()
		startUserInfo := auth.userInfoCalls.Load()
		require.Eventually(t, func() bool {
			return auth.refreshCalls.Load() > startRefresh && auth.userInfoCalls.Load() > startUserInfo
		}, 5*time.Second, 10*time.Millisecond, "schedulers did not fire while holding lease")

		// Arm a session whose refresh timer is due shortly after lease exit.
		pendingID := "sess-pending-" + string(rune('0'+cycle))
		_, err := session.Put(t.Context(), db, &session.Session{
			Id:        pendingID,
			UserId:    u.Id,
			IssuedAt:  timestamppb.New(time.Now()),
			ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
			OauthToken: &session.OAuthToken{
				AccessToken:  "at-pending",
				RefreshToken: "rt-pending",
				TokenType:    "Bearer",
				ExpiresAt:    timestamppb.New(time.Now().Add(70 * time.Millisecond)),
			},
		})
		require.NoError(t, err)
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
		refreshMapLen := len(mgr.refreshSessionSchedulers)
		userInfoMapLen := len(mgr.updateUserInfoSchedulers)
		mgr.mu.Unlock()
		assert.Zero(t, refreshMapLen, "session refresh schedulers must be removed when RunLeased returns")
		assert.Zero(t, userInfoMapLen, "user info schedulers must be removed when RunLeased returns")

		afterRefresh := auth.refreshCalls.Load()
		afterUserInfo := auth.userInfoCalls.Load()
		time.Sleep(120 * time.Millisecond)
		assert.Equal(t, afterRefresh, auth.refreshCalls.Load(), "session refresh scheduler must not fire after RunLeased returns")
		assert.Equal(t, afterUserInfo, auth.userInfoCalls.Load(), "user info scheduler must not fire after RunLeased returns")
	}

	// First lease cycle, then re-acquire to verify clean restart and second teardown.
	runOnce(1)
	runOnce(2)
}
