package manager

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/analytics"
	dtestutil "github.com/pomerium/pomerium/pkg/databrokerutil/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/storage"
)

type stubAuthenticator struct {
	identity.Authenticator

	refreshCalls  atomic.Int32
	userInfoCalls atomic.Int32
	onRefresh     func(context.Context, *oauth2.Token, identity.State) (*oauth2.Token, error)
	onUserInfo    func(context.Context, *oauth2.Token, any) error
}

func (a *stubAuthenticator) Refresh(ctx context.Context, tok *oauth2.Token, state identity.State) (*oauth2.Token, error) {
	a.refreshCalls.Add(1)
	if a.onRefresh != nil {
		return a.onRefresh(ctx, tok, state)
	}
	return tok, nil
}

func (a *stubAuthenticator) UpdateUserInfo(ctx context.Context, tok *oauth2.Token, v any) error {
	a.userInfoCalls.Add(1)
	if a.onUserInfo != nil {
		return a.onUserInfo(ctx, tok, v)
	}
	return nil
}

type recordingDataBroker struct {
	databroker.DataBrokerServiceClient

	mu      sync.Mutex
	puts    []*databroker.PutRequest
	patches []*databroker.PatchRequest
}

func (r *recordingDataBroker) Put(ctx context.Context, in *databroker.PutRequest, opts ...grpc.CallOption) (*databroker.PutResponse, error) {
	r.mu.Lock()
	r.puts = append(r.puts, proto.CloneOf(in))
	r.mu.Unlock()
	return r.DataBrokerServiceClient.Put(ctx, in, opts...)
}

func (r *recordingDataBroker) Patch(ctx context.Context, in *databroker.PatchRequest, opts ...grpc.CallOption) (*databroker.PatchResponse, error) {
	r.mu.Lock()
	r.patches = append(r.patches, proto.CloneOf(in))
	r.mu.Unlock()
	return r.DataBrokerServiceClient.Patch(ctx, in, opts...)
}

func (r *recordingDataBroker) reset() {
	r.mu.Lock()
	r.puts, r.patches = nil, nil
	r.mu.Unlock()
}

func (r *recordingDataBroker) writeCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.puts) + len(r.patches)
}

func (r *recordingDataBroker) recordWrites(typeURL string) (puts int, patchMasks [][]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, req := range r.puts {
		for _, rec := range req.GetRecords() {
			if rec.GetType() == typeURL {
				puts++
			}
		}
	}
	for _, req := range r.patches {
		for _, rec := range req.GetRecords() {
			if rec.GetType() == typeURL {
				patchMasks = append(patchMasks, req.GetFieldMask().GetPaths())
			}
		}
	}
	return puts, patchMasks
}

func newTestSession(now time.Time, sessionTTL, tokenTTL time.Duration) (*user.User, *session.Session) {
	u := &user.User{Id: "user-1", Email: "alice@example.com"}
	s := &session.Session{
		Id: "session-1", UserId: u.Id,
		IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(sessionTTL)),
		OauthToken: &session.OAuthToken{
			AccessToken: "access-1", RefreshToken: "refresh-1", TokenType: "Bearer",
			ExpiresAt: timestamppb.New(now.Add(tokenTTL)),
		},
	}
	return u, s
}

func seedSession(t *testing.T, u *user.User, s *session.Session) databroker.DataBrokerServiceClient {
	t.Helper()
	db := dtestutil.NewTestDatabroker(t)
	_, err := databroker.Put(t.Context(), db, u)
	require.NoError(t, err)
	_, err = session.Put(t.Context(), db, s)
	require.NoError(t, err)
	return db
}

func seedManager(
	t *testing.T,
	u *user.User,
	s *session.Session,
	auth identity.Authenticator,
	extraOpts ...Option,
) (*Manager, *recordingDataBroker, func()) {
	t.Helper()
	db := &recordingDataBroker{DataBrokerServiceClient: seedSession(t, u, s)}
	opts := append([]Option{
		WithDataBrokerClient(db),
		WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
			return auth, nil
		}),
	}, extraOpts...)
	mgr := New(analytics.New(), opts...)
	mgr.onUpdateUser(t.Context(), u)
	mgr.onUpdateSession(t.Context(), s)
	stop := func() {
		mgr.onDeleteAllSessions(context.Background())
		mgr.onDeleteAllUsers(context.Background())
	}
	return mgr, db, stop
}

func TestRefreshSession(t *testing.T) {
	t.Run("session does not exist", func(t *testing.T) {
		auth := &stubAuthenticator{}
		db := &recordingDataBroker{DataBrokerServiceClient: dtestutil.NewTestDatabroker(t)}
		mgr := New(analytics.New(),
			WithDataBrokerClient(db),
			WithGetAuthenticator(func(context.Context, string) (identity.Authenticator, error) { return auth, nil }),
		)
		mgr.refreshSession(t.Context(), "session-1")
		assert.Zero(t, auth.refreshCalls.Load())
		assert.Zero(t, db.writeCount())
	})
	t.Run("no authenticator", func(t *testing.T) {
		u, s := newTestSession(time.Now(), 24*time.Hour, time.Hour)
		mgr, db, stop := seedManager(t, u, s, nil,
			WithGetAuthenticator(func(context.Context, string) (identity.Authenticator, error) {
				return nil, errors.New("no authenticator")
			}),
		)
		defer stop()

		mgr.refreshSession(t.Context(), s.Id)
		_, err := session.Get(t.Context(), db, s.Id)
		assert.True(t, storage.IsNotFound(err), "missing authenticator must delete session, got err=%v", err)
	})
	t.Run("refresh disabled", func(t *testing.T) {
		u, s := newTestSession(time.Now(), 24*time.Hour, time.Hour)
		s.RefreshDisabled = true
		auth := &stubAuthenticator{}
		mgr, db, stop := seedManager(t, u, s, auth)
		defer stop()

		mgr.refreshSession(t.Context(), s.Id)
		assert.Zero(t, auth.refreshCalls.Load())
		assert.Zero(t, db.writeCount())
	})
	t.Run("missing token", func(t *testing.T) {
		u, s := newTestSession(time.Now(), 24*time.Hour, time.Hour)
		s.OauthToken = nil
		auth := &stubAuthenticator{}
		mgr, db, stop := seedManager(t, u, s, auth)
		defer stop()

		mgr.refreshSession(t.Context(), s.Id)
		assert.Zero(t, auth.refreshCalls.Load())
		assert.Zero(t, db.writeCount())
	})
	t.Run("ok", func(t *testing.T) {
		newExpiry := time.Now().Add(time.Hour).Truncate(time.Millisecond)
		auth := &stubAuthenticator{
			onRefresh: func(context.Context, *oauth2.Token, identity.State) (*oauth2.Token, error) {
				return &oauth2.Token{
					AccessToken: "new-access-token", RefreshToken: "new-refresh-token", Expiry: newExpiry,
				}, nil
			},
			onUserInfo: func(_ context.Context, _ *oauth2.Token, v any) error {
				return json.Unmarshal([]byte(`{"department":"research"}`), v)
			},
		}
		u, s := newTestSession(time.Now(), 24*time.Hour, time.Minute)
		mgr, db, stop := seedManager(t, u, s, auth)
		defer stop()

		// Set an out-of-mask field in the databroker after seeding the manager
		// to prove refreshSession uses Patch with its FieldMask rather than Put.
		stored := proto.CloneOf(s)
		stored.ImpersonateSessionId = new("keep-impersonate")
		_, err := session.Put(t.Context(), db, stored)
		require.NoError(t, err)
		db.reset()

		mgr.refreshSession(t.Context(), s.Id)

		sessPuts, sessMasks := db.recordWrites(grpcutil.GetTypeURL(new(session.Session)))
		assert.Zero(t, sessPuts)
		assert.Equal(t, [][]string{{"oauth_token", "id_token", "claims"}}, sessMasks)
		userPuts, _ := db.recordWrites(grpcutil.GetTypeURL(new(user.User)))
		assert.Equal(t, 1, userPuts)

		got, err := session.Get(t.Context(), db, s.Id)
		require.NoError(t, err)
		assert.Equal(t, "new-access-token", got.GetOauthToken().GetAccessToken())
		assert.Equal(t, "new-refresh-token", got.GetOauthToken().GetRefreshToken())
		assert.True(t, newExpiry.Equal(got.GetOauthToken().GetExpiresAt().AsTime()), "want expiry %v, got %v", newExpiry, got.GetOauthToken().GetExpiresAt().AsTime())
		assert.Equal(t, "keep-impersonate", got.GetImpersonateSessionId())
		assert.Equal(t, []any{"research"}, got.GetClaims()["department"].AsSlice())
	})
	t.Run("definitive refusal deletes on first attempt", func(t *testing.T) {
		auth := &stubAuthenticator{
			onRefresh: func(context.Context, *oauth2.Token, identity.State) (*oauth2.Token, error) {
				return nil, errors.New("invalid_grant")
			},
		}
		u, s := newTestSession(time.Now(), 24*time.Hour, time.Hour)
		mgr, db, stop := seedManager(t, u, s, auth)
		defer stop()

		mgr.refreshSession(t.Context(), s.Id)

		assert.Equal(t, int32(1), auth.refreshCalls.Load())
		_, err := session.Get(t.Context(), db, s.Id)
		assert.True(t, storage.IsNotFound(err), "definitive refusal must delete session, got err=%v", err)
	})
}
