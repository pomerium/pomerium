package manager

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/analytics"
	"github.com/pomerium/pomerium/internal/testutil/matchers"
	dtestutil "github.com/pomerium/pomerium/pkg/databrokerutil/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/databroker/mock_databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/protoutil"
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
) (*Manager, databroker.DataBrokerServiceClient, func()) {
	t.Helper()
	db := seedSession(t, u, s)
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
	validSession := func() *session.Session {
		iat := time.Now()
		return &session.Session{
			Id:        "session-1",
			UserId:    "user-1",
			IssuedAt:  timestamppb.New(iat),
			ExpiresAt: timestamppb.New(iat.Add(24 * time.Hour)),
			OauthToken: &session.OAuthToken{
				AccessToken:  "fake-access-token",
				RefreshToken: "fake-refresh-token",
			},
		}
	}

	newMgr := func(t *testing.T, auth identity.Authenticator, authErr error) (*Manager, *mock_databroker.MockDataBrokerServiceClient) {
		t.Helper()
		client := mock_databroker.NewMockDataBrokerServiceClient(gomock.NewController(t))
		opts := []Option{WithDataBrokerClient(client)}
		if auth != nil || authErr != nil {
			opts = append(opts, WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return auth, authErr
			}))
		}
		return New(analytics.New(), opts...), client
	}

	t.Run("session does not exist", func(t *testing.T) {
		mgr, _ := newMgr(t, nil, nil)
		mgr.refreshSession(t.Context(), "session-1")
	})
	t.Run("no authenticator", func(t *testing.T) {
		mgr, client := newMgr(t, nil, errors.New("no authenticator"))
		sess := validSession()
		record := &databroker.Record{
			Type: "type.googleapis.com/session.Session",
			Id:   sess.Id,
			Data: protoutil.NewAny(sess),
		}
		client.EXPECT().Get(gomock.Any(), matchers.ProtoEq(&databroker.GetRequest{
			Type: record.Type,
			Id:   sess.Id,
		})).Return(&databroker.GetResponse{Record: record}, nil)
		client.EXPECT().Put(gomock.Any(), mock_databroker.DeleteRequestFor(record))
		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
	})
	t.Run("refresh disabled", func(t *testing.T) {
		mgr, _ := newMgr(t, &stubAuthenticator{}, nil)
		sess := validSession()
		sess.RefreshDisabled = true
		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
	})
	t.Run("missing token", func(t *testing.T) {
		mgr, _ := newMgr(t, &stubAuthenticator{}, nil)
		sess := validSession()
		sess.OauthToken = nil
		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
	})
	t.Run("ok", func(t *testing.T) {
		newToken := &oauth2.Token{
			AccessToken:  "new-access-token",
			RefreshToken: "new-refresh-token",
			Expiry:       time.Now().Add(time.Hour),
		}
		auth := &stubAuthenticator{
			onRefresh: func(context.Context, *oauth2.Token, identity.State) (*oauth2.Token, error) {
				return newToken, nil
			},
		}
		mgr, client := newMgr(t, auth, nil)

		sess := validSession()
		updated := proto.CloneOf(sess)
		updated.OauthToken = &session.OAuthToken{
			AccessToken:  "new-access-token",
			RefreshToken: "new-refresh-token",
			ExpiresAt:    timestamppb.New(newToken.Expiry),
		}
		client.EXPECT().Patch(gomock.Any(), matchers.ProtoEq(&databroker.PatchRequest{
			Records: []*databroker.Record{{
				Type: "type.googleapis.com/session.Session",
				Id:   updated.Id,
				Data: protoutil.NewAny(updated),
			}},
			FieldMask: &fieldmaskpb.FieldMask{
				Paths: []string{"oauth_token", "id_token", "claims"},
			},
		})).Return(&databroker.PatchResponse{}, nil)
		u := &user.User{Id: "user-1"}
		client.EXPECT().Put(gomock.Any(), matchers.ProtoEq(&databroker.PutRequest{
			Records: []*databroker.Record{{
				Type: "type.googleapis.com/user.User",
				Id:   "user-1",
				Data: protoutil.NewAny(u),
			}},
		}))

		mgr.onUpdateUser(t.Context(), u)
		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
	})
	t.Run("definitive refusal deletes on first attempt", func(t *testing.T) {
		auth := &stubAuthenticator{
			onRefresh: func(context.Context, *oauth2.Token, identity.State) (*oauth2.Token, error) {
				return nil, errors.New("invalid_grant")
			},
		}
		sess := validSession()
		mgr, db, stop := seedManager(t, &user.User{Id: sess.UserId}, sess, auth)
		defer stop()

		mgr.refreshSession(t.Context(), sess.Id)

		assert.Equal(t, int32(1), auth.refreshCalls.Load())
		_, err := session.Get(t.Context(), db, sess.Id)
		assert.True(t, storage.IsNotFound(err), "definitive refusal must delete session, got err=%v", err)
	})
}
