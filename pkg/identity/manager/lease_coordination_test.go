package manager

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/analytics"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
)

// TestConcurrentRefreshLeaseCoordination runs two Managers against one shared
// databroker with a single-use rotating refresh token. Only the leaseholder
// refreshes, and when it stops the standby acquires the lease and takes over.
func TestConcurrentRefreshLeaseCoordination(t *testing.T) {
	t.Parallel()

	now := time.Now()
	u := &user.User{Id: "user-1", Email: "alice@example.com"}
	s := &session.Session{
		Id: "sess-lease", UserId: u.Id,
		IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(time.Hour)),
		OauthToken: &session.OAuthToken{
			AccessToken: "at-0", RefreshToken: "rt-0", TokenType: "Bearer",
			ExpiresAt: timestamppb.New(now.Add(300 * time.Millisecond)),
		},
	}
	db := seedSession(t, u, s)

	var (
		mu            sync.Mutex
		activeTok     = "rt-0"
		seq           int
		dupRefreshes  atomic.Int32
		lastRefresher atomic.Pointer[string]
		refreshedCh   = make(chan string, 32)
	)
	authFor := func(owner string) identity.Authenticator {
		return &stubAuthenticator{
			onRefresh: func(ctx context.Context, tok *oauth2.Token, _ identity.State) (*oauth2.Token, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				mu.Lock()
				defer mu.Unlock()
				if tok.RefreshToken != activeTok {
					dupRefreshes.Add(1)
					return nil, errors.New("invalid_grant: refresh token already rotated")
				}
				seq++
				activeTok = fmt.Sprintf("rt-%d", seq)
				lastRefresher.Store(&owner)
				select {
				case refreshedCh <- owner:
				default:
				}
				return &oauth2.Token{
					AccessToken: fmt.Sprintf("at-%d", seq), RefreshToken: activeTok,
					TokenType: "Bearer", Expiry: time.Now().Add(1200 * time.Millisecond),
				}, nil
			},
		}
	}

	startMgr := func(owner string) (context.CancelFunc, <-chan error) {
		mgr := New(
			analytics.New(),
			WithDataBrokerClient(db),
			WithLeaseTTL(400*time.Millisecond),
			WithSessionRefreshGracePeriod(150*time.Millisecond),
			WithSessionRefreshCoolOffDuration(150*time.Millisecond),
			WithUpdateUserInfoInterval(time.Hour),
			WithGetAuthenticator(func(context.Context, string) (identity.Authenticator, error) {
				return authFor(owner), nil
			}),
		)
		ctx, cancel := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() { errCh <- mgr.Run(ctx) }()
		t.Cleanup(cancel)
		return cancel, errCh
	}

	cancelA, errChA := startMgr("mgr-a")
	cancelB, errChB := startMgr("mgr-b")

	var firstOwner string
	select {
	case firstOwner = <-refreshedCh:
	case <-time.After(10 * time.Second):
		t.Fatal("neither manager refreshed the session within 10s")
	}

	require.Eventually(t, func() bool {
		got, err := session.Get(t.Context(), db, s.Id)
		return err == nil && got.GetOauthToken().GetRefreshToken() == "rt-1"
	}, 5*time.Second, 20*time.Millisecond, "leaseholder did not persist first rotated token")
	assert.Equal(t, firstOwner, *lastRefresher.Load(), "only the single leaseholder should refresh")
	assert.Zero(t, dupRefreshes.Load(), "concurrent managers must not double-refresh")

	expectedStandby := "mgr-b"
	if firstOwner == "mgr-a" {
		cancelA()
		<-errChA
	} else {
		expectedStandby = "mgr-a"
		cancelB()
		<-errChB
	}

	require.Eventually(t, func() bool {
		cur := lastRefresher.Load()
		return cur != nil && *cur == expectedStandby
	}, 10*time.Second, 50*time.Millisecond, "standby %s did not take over refresh after %s stopped", expectedStandby, firstOwner)

	assert.Zero(t, dupRefreshes.Load(), "failover must not cause duplicate token refresh")
	got, err := session.Get(t.Context(), db, s.Id)
	require.NoError(t, err, "session must remain valid across leaseholder failover")
	assert.NotEqual(t, "at-0", got.GetOauthToken().GetAccessToken())
}
