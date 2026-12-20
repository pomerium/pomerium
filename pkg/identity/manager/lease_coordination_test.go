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
	dtestutil "github.com/pomerium/pomerium/pkg/databrokerutil/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
)

// rotatingAuthenticator enforces single-use refresh tokens: if two managers
// refresh the same token concurrently, the second receives a permanent error
// (just like an OIDC provider with refresh token rotation).
type rotatingAuthenticator struct {
	identity.Authenticator

	mu                 sync.Mutex
	activeRefreshTok   string
	refreshSeq         int
	duplicateRefreshes atomic.Int32
	lastRefresher      atomic.Pointer[string]
	refreshedCh        chan string
}

func (a *rotatingAuthenticator) Refresh(ctx context.Context, tok *oauth2.Token, _ identity.State) (*oauth2.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if tok.RefreshToken != a.activeRefreshTok {
		a.duplicateRefreshes.Add(1)
		return nil, errors.New("invalid_grant: refresh token already rotated")
	}
	a.refreshSeq++
	a.activeRefreshTok = fmt.Sprintf("rt-%d", a.refreshSeq)
	return &oauth2.Token{
		AccessToken:  fmt.Sprintf("at-%d", a.refreshSeq),
		RefreshToken: a.activeRefreshTok,
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(1200 * time.Millisecond),
	}, nil
}

func (a *rotatingAuthenticator) UpdateUserInfo(_ context.Context, _ *oauth2.Token, _ any) error {
	return nil
}

type labeledAuthenticator struct {
	*rotatingAuthenticator
	owner string
}

func (l *labeledAuthenticator) Refresh(ctx context.Context, tok *oauth2.Token, s identity.State) (*oauth2.Token, error) {
	res, err := l.rotatingAuthenticator.Refresh(ctx, tok, s)
	if err == nil {
		owner := l.owner
		l.lastRefresher.Store(&owner)
		select {
		case l.refreshedCh <- owner:
		default:
		}
	}
	return res, err
}

// TestConcurrentRefreshLeaseCoordination runs two Managers against one shared
// databroker with a rotating-refresh-token authenticator. Only the leaseholder
// refreshes, and when it stops the standby acquires the lease and takes over.
func TestConcurrentRefreshLeaseCoordination(t *testing.T) {
	t.Parallel()

	db := dtestutil.NewTestDatabroker(t)
	now := time.Now()
	u := &user.User{Id: "user-1", Email: "alice@example.com"}
	s := &session.Session{
		Id:        "sess-lease",
		UserId:    u.Id,
		IssuedAt:  timestamppb.New(now),
		ExpiresAt: timestamppb.New(now.Add(time.Hour)),
		OauthToken: &session.OAuthToken{
			AccessToken:  "at-0",
			RefreshToken: "rt-0",
			TokenType:    "Bearer",
			ExpiresAt:    timestamppb.New(now.Add(300 * time.Millisecond)),
		},
	}
	_, err := databroker.Put(t.Context(), db, u)
	require.NoError(t, err)
	_, err = session.Put(t.Context(), db, s)
	require.NoError(t, err)

	sharedAuth := &rotatingAuthenticator{
		activeRefreshTok: "rt-0",
		refreshedCh:      make(chan string, 32),
	}

	newManager := func(owner string) *Manager {
		return New(
			analytics.New(),
			WithDataBrokerClient(db),
			WithLeaseTTL(400*time.Millisecond),
			WithSessionRefreshGracePeriod(150*time.Millisecond),
			WithSessionRefreshCoolOffDuration(150*time.Millisecond),
			WithUpdateUserInfoInterval(time.Hour),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return &labeledAuthenticator{rotatingAuthenticator: sharedAuth, owner: owner}, nil
			}),
		)
	}

	mgrA := newManager("mgr-a")
	mgrB := newManager("mgr-b")

	ctxA, cancelA := context.WithCancel(t.Context())
	ctxB, cancelB := context.WithCancel(t.Context())
	defer cancelA()
	defer cancelB()

	errChA := make(chan error, 1)
	errChB := make(chan error, 1)
	go func() { errChA <- mgrA.Run(ctxA) }()
	go func() { errChB <- mgrB.Run(ctxB) }()

	// Wait for initial refresh and identify the first leaseholder.
	var firstOwner string
	select {
	case firstOwner = <-sharedAuth.refreshedCh:
	case <-time.After(10 * time.Second):
		t.Fatal("neither manager refreshed the session within 10s")
	}

	// Wait for the first refresh to persist in the databroker before stopping
	// the leaseholder, leaving a quiet window before the next scheduled refresh.
	require.Eventually(t, func() bool {
		got, err := session.Get(t.Context(), db, s.Id)
		return err == nil && got.GetOauthToken().GetRefreshToken() == "rt-1"
	}, 5*time.Second, 20*time.Millisecond, "leaseholder did not persist first rotated token")
	assert.Equal(t, firstOwner, *sharedAuth.lastRefresher.Load(), "only the single leaseholder should refresh")

	assert.Zero(t, sharedAuth.duplicateRefreshes.Load(), "concurrent managers must not double-refresh")

	// Stop the active leaseholder and verify the standby acquires the lease and continues refreshing.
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
		cur := sharedAuth.lastRefresher.Load()
		return cur != nil && *cur == expectedStandby
	}, 10*time.Second, 50*time.Millisecond, "standby %s did not take over refresh after %s stopped", expectedStandby, firstOwner)

	assert.Zero(t, sharedAuth.duplicateRefreshes.Load(), "failover must not cause duplicate token refresh")
	got, err := session.Get(t.Context(), db, s.Id)
	require.NoError(t, err, "session must remain valid across leaseholder failover")
	assert.NotEqual(t, "at-0", got.GetOauthToken().GetAccessToken())

	cancelA()
	cancelB()
}
