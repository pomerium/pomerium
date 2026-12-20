package authorize

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

// memDataBroker is a synchronous in-memory DataBrokerServiceClient with no
// background goroutines, suitable for use inside testing/synctest bubbles.
type memDataBroker struct {
	databroker.DataBrokerServiceClient

	mu      sync.Mutex
	version uint64
	records map[string]map[string]*databroker.Record
}

func newMemDataBroker() *memDataBroker {
	return &memDataBroker{records: make(map[string]map[string]*databroker.Record)}
}

func (m *memDataBroker) SyncLatest(_ context.Context, _ *databroker.SyncLatestRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[databroker.SyncLatestResponse], error) {
	return nil, status.Error(codes.Unimplemented, "not implemented")
}

func (m *memDataBroker) Get(_ context.Context, in *databroker.GetRequest, _ ...grpc.CallOption) (*databroker.GetResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.records[in.GetType()][in.GetId()]
	if r == nil || r.GetDeletedAt() != nil {
		return nil, status.Error(codes.NotFound, "not found")
	}
	return &databroker.GetResponse{Record: proto.CloneOf(r)}, nil
}

func (m *memDataBroker) Put(_ context.Context, in *databroker.PutRequest, _ ...grpc.CallOption) (*databroker.PutResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*databroker.Record
	for _, rec := range in.GetRecords() {
		m.version++
		cp := proto.CloneOf(rec)
		cp.Version = m.version
		if m.records[cp.GetType()] == nil {
			m.records[cp.GetType()] = make(map[string]*databroker.Record)
		}
		m.records[cp.GetType()][cp.GetId()] = cp
		out = append(out, proto.CloneOf(cp))
	}
	return &databroker.PutResponse{ServerVersion: 1, Records: out}, nil
}

func (m *memDataBroker) Query(_ context.Context, in *databroker.QueryRequest, _ ...grpc.CallOption) (*databroker.QueryResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Match both direct {"id": ...} filters and SetFilterByIDOrIndex {"$or": [{"id": ...}, {"$index": ...}]}.
	wantID, hasFilter := filterID(in.GetFilter().AsMap())
	var out []*databroker.Record
	for _, r := range m.records[in.GetType()] {
		if r.GetDeletedAt() != nil {
			continue
		}
		if hasFilter && r.GetId() != wantID {
			continue
		}
		if q := in.GetQuery(); q != "" && r.GetId() != q {
			continue
		}
		out = append(out, proto.CloneOf(r))
	}
	return &databroker.QueryResponse{
		Records:       out,
		TotalCount:    int64(len(out)),
		ServerVersion: 1,
		RecordVersion: m.version,
	}, nil
}

func filterID(m map[string]any) (string, bool) {
	if id, ok := m["id"].(string); ok {
		return id, true
	}
	if clauses, ok := m["$or"].([]any); ok {
		for _, c := range clauses {
			if cm, ok := c.(map[string]any); ok {
				if id, ok := cm["id"].(string); ok {
					return id, true
				}
			}
		}
	}
	return "", false
}

// TestCheck_ExactExpiryBoundaries uses testing/synctest to verify that known
// session, non-refreshable access-token, and service-account deadlines allow
// requests 1ns before expiry and deny on the first request past the deadline.
func TestCheck_ExactExpiryBoundaries(t *testing.T) {
	route := config.Policy{
		From:                      "https://app.example.com",
		To:                        mustParseWeightedURLs(t, "https://upstream.example.com"),
		AllowAnyAuthenticatedUser: true,
	}

	cases := []struct {
		name string
		ttl  time.Duration
		seed func(t *testing.T, h *checkHarness, idpID string, t0 time.Time) string
	}{
		{
			name: "session expires_at",
			ttl:  10 * time.Minute,
			seed: func(t *testing.T, h *checkHarness, idpID string, t0 time.Time) string {
				return h.putSession(t.Context(),
					session.Create(idpID, "sess-exp", "user-1", t0, 10*time.Minute),
					&user.User{Id: "user-1", Email: "alice@example.com"},
				)
			},
		},
		{
			name: "non-refreshable access token expiry",
			ttl:  5 * time.Minute,
			seed: func(t *testing.T, h *checkHarness, idpID string, t0 time.Time) string {
				s := session.Create(idpID, "sess-tok", "user-1", t0, time.Hour)
				s.RefreshDisabled = true
				s.OauthToken = &session.OAuthToken{
					AccessToken: "at-short",
					ExpiresAt:   timestamppb.New(t0.Add(5 * time.Minute)),
				}
				return h.putSession(t.Context(), s, &user.User{Id: "user-1", Email: "alice@example.com"})
			},
		},
		{
			name: "service account expires_at",
			ttl:  10 * time.Minute,
			seed: func(t *testing.T, h *checkHarness, idpID string, t0 time.Time) string {
				u := &user.User{Id: "user-sa", Email: "sa@example.com"}
				_, err := databroker.Put(t.Context(), h.db, u)
				require.NoError(t, err)
				sa := &user.ServiceAccount{
					Id:        "sa-1",
					UserId:    u.Id,
					IssuedAt:  timestamppb.New(t0),
					ExpiresAt: timestamppb.New(t0.Add(10 * time.Minute)),
				}
				resPut, err := databroker.Put(t.Context(), h.db, sa)
				require.NoError(t, err)
				return h.writeHandle(&session.Handle{
					Id:                      sa.Id,
					IdentityProviderId:      idpID,
					DatabrokerServerVersion: new(resPut.GetServerVersion()),
					DatabrokerRecordVersion: new(resPut.GetRecord().GetVersion()),
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCheckHarness(t, newMemDataBroker(), []config.Policy{route})
			idp, err := h.opts.GetIdentityProviderForPolicy(&h.opts.Policies[0])
			require.NoError(t, err)

			synctest.Test(t, func(t *testing.T) {
				cookie := tc.seed(t, h, idp.GetId(), time.Now())

				// 1ns before expiry: allowed.
				time.Sleep(tc.ttl - time.Nanosecond)
				synctest.Wait()
				res := h.check(t.Context(), "app.example.com", http.MethodGet, "/", "", cookie, nil)
				assert.EqualValues(t, codes.OK, res.GetStatus().GetCode(), "must allow 1ns before expiry")

				// Session.Validate checks now.After(expiresAt) and store.go checks
				// expiresAt.Before(now), so enforcement triggers 1ns past the deadline.
				time.Sleep(2 * time.Nanosecond)
				synctest.Wait()
				res = h.check(t.Context(), "app.example.com", http.MethodGet, "/", "", cookie, nil)
				require.NotNil(t, res.GetDeniedResponse(), "must deny on first request past expiry")
				assert.EqualValues(t, http.StatusUnauthorized, res.GetDeniedResponse().GetStatus().GetCode())
			})
		})
	}
}
