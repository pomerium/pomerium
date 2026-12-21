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

	"github.com/pomerium/pomerium/internal/analytics"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/identity"
)

func TestConcurrentRefreshLeaseCoordination(t *testing.T) {
	t.Parallel()

	u, s := newTestSession(time.Now(), time.Hour, 300*time.Millisecond)
	db := seedSession(t, u, s)

	type refreshEvent struct {
		owner, access, refresh string
	}
	var (
		mu           sync.Mutex
		activeTok    = s.GetOauthToken().GetRefreshToken()
		seq          int
		dupRefreshes atomic.Int32
		refreshedCh  = make(chan refreshEvent, 32)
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
				accessTok := fmt.Sprintf("at-%s-%d", owner, seq)
				activeTok = fmt.Sprintf("rt-%s-%d", owner, seq)
				select {
				case refreshedCh <- refreshEvent{owner: owner, access: accessTok, refresh: activeTok}:
				default:
				}
				return &oauth2.Token{
					AccessToken: accessTok, RefreshToken: activeTok,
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

	var firstEv refreshEvent
	select {
	case firstEv = <-refreshedCh:
	case <-time.After(10 * time.Second):
		t.Fatal("neither manager refreshed the session within 10s")
	}

	require.Eventually(t, func() bool {
		got, err := session.Get(t.Context(), db, s.Id)
		return err == nil && got.GetOauthToken().GetRefreshToken() == firstEv.refresh
	}, 5*time.Second, 20*time.Millisecond, "leaseholder did not persist first rotated token")
	assert.Zero(t, dupRefreshes.Load(), "concurrent managers must not double-refresh")

	expectedStandby := "mgr-b"
	if firstEv.owner == "mgr-a" {
		cancelA()
		<-errChA
	} else {
		expectedStandby = "mgr-a"
		cancelB()
		<-errChB
	}

	var standbyEv refreshEvent
	deadline := time.After(10 * time.Second)
	for standbyEv.owner != expectedStandby {
		select {
		case ev := <-refreshedCh:
			if ev.owner == expectedStandby {
				standbyEv = ev
			}
		case <-deadline:
			t.Fatalf("standby %s did not take over refresh after %s stopped", expectedStandby, firstEv.owner)
		}
	}

	require.Eventually(t, func() bool {
		got, err := session.Get(t.Context(), db, s.Id)
		return err == nil &&
			got.GetOauthToken().GetAccessToken() == standbyEv.access &&
			got.GetOauthToken().GetRefreshToken() == standbyEv.refresh
	}, 5*time.Second, 20*time.Millisecond, "standby %s did not persist rotated token %s", expectedStandby, standbyEv.access)
	assert.Zero(t, dupRefreshes.Load(), "failover must not cause duplicate token refresh")
}
