package databroker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/databrokerutil"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	sessionpb "github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

type testSyncerHandler struct {
	getDataBrokerServiceClient func() databrokerpb.DataBrokerServiceClient
	clearRecords               func(ctx context.Context)
	updateRecords              func(ctx context.Context, serverVersion uint64, records []*databrokerpb.Record)
}

func (h testSyncerHandler) GetDataBrokerServiceClient() databrokerpb.DataBrokerServiceClient {
	return h.getDataBrokerServiceClient()
}

func (h testSyncerHandler) ClearRecords(ctx context.Context) {
	h.clearRecords(ctx)
}

func (h testSyncerHandler) UpdateRecords(ctx context.Context, serverVersion uint64, records []*databrokerpb.Record) {
	h.updateRecords(ctx, serverVersion, records)
}

func newServer(tb testing.TB) Server {
	tb.Helper()

	srv := NewBackendServer(telemetry.NewNoopProvider())
	tb.Cleanup(srv.Stop)
	srv.OnConfigChange(tb.Context(), config.New(&config.Options{
		DataBroker: config.DataBrokerOptions{StorageType: config.StorageInMemoryName},
		SharedKey:  cryptutil.NewBase64Key(),
	}))
	return srv
}

func TestServer_Get(t *testing.T) {
	t.Parallel()

	t.Run("ignore deleted", func(t *testing.T) {
		srv := newServer(t)

		s := new(sessionpb.Session)
		s.Id = "1"
		data := protoutil.NewAny(s)
		_, err := srv.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{{
				Type: data.TypeUrl,
				Id:   s.Id,
				Data: data,
			}},
		})
		assert.NoError(t, err)
		_, err = srv.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{{
				Type:      data.TypeUrl,
				Id:        s.Id,
				DeletedAt: timestamppb.Now(),
			}},
		})
		assert.NoError(t, err)
		_, err = srv.Get(t.Context(), &databrokerpb.GetRequest{
			Type: data.TypeUrl,
			Id:   s.Id,
		})
		assert.Error(t, err)
		assert.Equal(t, codes.NotFound, status.Code(err))
	})
}

func TestServer_Patch(t *testing.T) {
	t.Parallel()

	srv := newServer(t)

	s := &sessionpb.Session{
		Id:         "1",
		OauthToken: &sessionpb.OAuthToken{AccessToken: "access-token"},
	}
	data := protoutil.NewAny(s)
	_, err := srv.Put(t.Context(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{{
			Type: data.TypeUrl,
			Id:   s.Id,
			Data: data,
		}},
	})
	require.NoError(t, err)

	fm, err := fieldmaskpb.New(s, "accessed_at")
	require.NoError(t, err)

	now := timestamppb.Now()
	s.AccessedAt = now
	s.OauthToken.AccessToken = "access-token-field-ignored"
	data = protoutil.NewAny(s)
	patchResponse, err := srv.Patch(t.Context(), &databrokerpb.PatchRequest{
		Records: []*databrokerpb.Record{{
			Type: data.TypeUrl,
			Id:   s.Id,
			Data: data,
		}},
		FieldMask: fm,
	})
	require.NoError(t, err)
	testutil.AssertProtoEqual(t, protoutil.NewAny(&sessionpb.Session{
		Id:         "1",
		AccessedAt: now,
		OauthToken: &sessionpb.OAuthToken{AccessToken: "access-token"},
	}), patchResponse.GetRecord().GetData())

	getResponse, err := srv.Get(t.Context(), &databrokerpb.GetRequest{
		Type: data.TypeUrl,
		Id:   s.Id,
	})
	require.NoError(t, err)
	testutil.AssertProtoEqual(t, protoutil.NewAny(&sessionpb.Session{
		Id:         "1",
		AccessedAt: now,
		OauthToken: &sessionpb.OAuthToken{AccessToken: "access-token"},
	}), getResponse.GetRecord().GetData())
}

func TestServer_Options(t *testing.T) {
	t.Parallel()

	srv := newServer(t)

	s := new(sessionpb.Session)
	s.Id = "1"
	data := protoutil.NewAny(s)
	_, err := srv.Put(t.Context(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{{
			Type: data.TypeUrl,
			Id:   s.Id,
			Data: data,
		}},
	})
	assert.NoError(t, err)
	_, err = srv.SetOptions(t.Context(), &databrokerpb.SetOptionsRequest{
		Type: data.TypeUrl,
		Options: &databrokerpb.Options{
			Capacity: proto.Uint64(1),
		},
	})
	assert.NoError(t, err)

	_, err = srv.GetOptions(t.Context(), &databrokerpb.GetOptionsRequest{
		Type: "",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	assert.True(t, ok)
	assert.Equal(t, codes.InvalidArgument, st.Code())

	opts, err := srv.GetOptions(t.Context(), &databrokerpb.GetOptionsRequest{
		Type: data.TypeUrl,
	})
	assert.NoError(t, err)
	assert.Equal(t, uint64(1), opts.Options.GetCapacity())

	_, err = srv.GetOptions(t.Context(), &databrokerpb.GetOptionsRequest{
		Type: "foo",
	})
	assert.Error(t, err)
	st, ok = status.FromError(err)
	assert.True(t, ok)
	assert.Equal(t, codes.NotFound, st.Code())
}

func TestServer_ClearKeepsRequiredOptions(t *testing.T) {
	t.Parallel()

	srv := newServer(t)

	_, err := srv.Clear(t.Context(), new(emptypb.Empty))
	require.NoError(t, err)

	res, err := srv.GetOptions(t.Context(), &databrokerpb.GetOptionsRequest{
		Type: "type.googleapis.com/session.SessionBinding",
	})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"session_id", "user_id"}, res.GetOptions().GetIndexableFields())
}

func TestServer_AbandonedMCPAuthorizationRequestExpires(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		srv := newServer(t)

		data := protoutil.NewAny(&oauth21proto.AuthorizationRequest{ClientId: "client"})
		_, err := srv.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{{Type: data.TypeUrl, Id: "abandoned", Data: data}},
		})
		require.NoError(t, err)

		res, err := srv.GetOptions(t.Context(), &databrokerpb.GetOptionsRequest{Type: data.TypeUrl})
		require.NoError(t, err)
		ttl := res.GetOptions().GetTtl().AsDuration()
		// upstream sign-in (15 minutes) plus authorization code (10 minutes)
		require.GreaterOrEqual(t, ttl, 25*time.Minute)

		time.Sleep(ttl - time.Minute)
		_, err = srv.Get(t.Context(), &databrokerpb.GetRequest{Type: data.TypeUrl, Id: "abandoned"})
		require.NoError(t, err, "request should be usable before the TTL")

		time.Sleep(3 * time.Minute)
		_, err = srv.Get(t.Context(), &databrokerpb.GetRequest{Type: data.TypeUrl, Id: "abandoned"})
		assert.Equal(t, codes.NotFound, status.Code(err), "abandoned request should be removed after the TTL")
	})
}

func TestServer_Lease(t *testing.T) {
	t.Parallel()

	srv := newServer(t)

	res, err := srv.AcquireLease(t.Context(), &databrokerpb.AcquireLeaseRequest{
		Name:     "TEST",
		Duration: durationpb.New(time.Second * 10),
	})
	assert.NoError(t, err)
	assert.NotEmpty(t, res.GetId())

	_, err = srv.RenewLease(t.Context(), &databrokerpb.RenewLeaseRequest{
		Name:     "TEST",
		Id:       res.GetId(),
		Duration: durationpb.New(time.Second * 10),
	})
	assert.NoError(t, err)

	_, err = srv.ReleaseLease(t.Context(), &databrokerpb.ReleaseLeaseRequest{
		Name: "TEST",
		Id:   res.GetId(),
	})
	assert.NoError(t, err)
}

func TestServer_Query(t *testing.T) {
	t.Parallel()

	srv := newServer(t)

	for i := range 10 {
		s := new(sessionpb.Session)
		s.Id = fmt.Sprint(i)
		data := protoutil.NewAny(s)
		_, err := srv.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{{
				Type: data.TypeUrl,
				Id:   s.Id,
				Data: data,
			}},
		})
		assert.NoError(t, err)
	}
	res, err := srv.Query(t.Context(), &databrokerpb.QueryRequest{
		Type: protoutil.GetTypeURL(new(sessionpb.Session)),
		Filter: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"$or": structpb.NewListValue(&structpb.ListValue{Values: []*structpb.Value{
					structpb.NewStructValue(&structpb.Struct{Fields: map[string]*structpb.Value{
						"id": structpb.NewStringValue("1"),
					}}),
					structpb.NewStructValue(&structpb.Struct{Fields: map[string]*structpb.Value{
						"id": structpb.NewStringValue("3"),
					}}),
					structpb.NewStructValue(&structpb.Struct{Fields: map[string]*structpb.Value{
						"id": structpb.NewStringValue("5"),
					}}),
					structpb.NewStructValue(&structpb.Struct{Fields: map[string]*structpb.Value{
						"id": structpb.NewStringValue("7"),
					}}),
				}}),
			},
		},
		Limit: 10,
	})
	assert.NoError(t, err)

	if assert.Len(t, res.Records, 4) {
		sort.Slice(res.Records, func(i, j int) bool {
			return res.Records[i].GetId() < res.Records[j].GetId()
		})
		assert.Equal(t, "1", res.Records[0].GetId())
		assert.Equal(t, "3", res.Records[1].GetId())
		assert.Equal(t, "5", res.Records[2].GetId())
		assert.Equal(t, "7", res.Records[3].GetId())
	}
}

func TestServer_Sync(t *testing.T) {
	t.Parallel()

	srv := newServer(t)

	s := new(sessionpb.Session)
	s.Id = "1"
	data := protoutil.NewAny(s)
	_, err := srv.Put(t.Context(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{{
			Type: data.TypeUrl,
			Id:   s.Id,
			Data: data,
		}},
	})
	assert.NoError(t, err)

	gs := grpc.NewServer()
	databrokerpb.RegisterDataBrokerServiceServer(gs, srv)
	li, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer li.Close()

	eg, ctx := errgroup.WithContext(t.Context())
	eg.Go(func() error {
		return gs.Serve(li)
	})
	eg.Go(func() error {
		defer gs.Stop()

		cc, err := grpc.DialContext(ctx, li.Addr().String(), grpc.WithInsecure())
		if err != nil {
			return err
		}
		defer cc.Close()

		clearRecords := make(chan struct{}, 10)
		updateRecords := make(chan uint64, 10)

		client := databrokerpb.NewDataBrokerServiceClient(cc)
		syncer := databrokerutil.NewSyncer(ctx, "TEST", testSyncerHandler{
			getDataBrokerServiceClient: func() databrokerpb.DataBrokerServiceClient {
				return client
			},
			clearRecords: func(_ context.Context) {
				clearRecords <- struct{}{}
			},
			updateRecords: func(_ context.Context, recordVersion uint64, _ []*databrokerpb.Record) {
				updateRecords <- recordVersion
			},
		})
		go syncer.Run(ctx)
		select {
		case <-clearRecords:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		select {
		case <-updateRecords:
		case <-ctx.Done():
			return context.Cause(ctx)

		}

		_, err = srv.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{{
				Type: data.TypeUrl,
				Id:   s.Id,
				Data: data,
			}},
		})
		assert.NoError(t, err)

		select {
		case <-updateRecords:
		case <-ctx.Done():
			return context.Cause(ctx)

		}
		return nil
	})
	assert.NoError(t, eg.Wait())
}

func TestServerInvalidStorage(t *testing.T) {
	t.Parallel()

	srv := newServer(t)
	srv.OnConfigChange(t.Context(), config.New(&config.Options{
		DataBroker: config.DataBrokerOptions{StorageType: "<INVALID>"},
		SharedKey:  cryptutil.NewBase64Key(),
	}))

	s := new(sessionpb.Session)
	s.Id = "1"
	data := protoutil.NewAny(s)
	_, err := srv.Put(t.Context(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{{
			Type: data.TypeUrl,
			Id:   s.Id,
			Data: data,
		}},
	})
	_ = assert.Error(t, err) && assert.Contains(t, err.Error(), "unsupported storage type")
}

func TestServerPostgres(t *testing.T) {
	t.Parallel()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	dsn := testutil.StartPostgres(t)
	srv := newServer(t)
	srv.OnConfigChange(t.Context(), config.New(&config.Options{
		DataBroker: config.DataBrokerOptions{
			StorageType:             "postgres",
			StorageConnectionString: dsn,
		},
	}))

	s := new(sessionpb.Session)
	s.Id = "1"
	data := protoutil.NewAny(s)
	_, err := srv.Put(t.Context(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{{
			Type: data.TypeUrl,
			Id:   s.Id,
			Data: data,
		}},
	})
	assert.NoError(t, err)

	gs := grpc.NewServer()
	databrokerpb.RegisterDataBrokerServiceServer(gs, srv)
	li, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer li.Close()

	eg, ctx := errgroup.WithContext(t.Context())
	eg.Go(func() error {
		return gs.Serve(li)
	})
	eg.Go(func() error {
		defer gs.Stop()

		cc, err := grpc.DialContext(ctx, li.Addr().String(), grpc.WithInsecure())
		if err != nil {
			return err
		}
		defer cc.Close()

		client := databrokerpb.NewDataBrokerServiceClient(cc)
		stream, err := client.SyncLatest(ctx, &databrokerpb.SyncLatestRequest{
			Type: data.TypeUrl,
		})
		if err != nil {
			return err
		}

		for {
			res, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return err
			}

			assert.NotNil(t, res)
		}

		return nil
	})
	assert.NoError(t, eg.Wait())
}

func TestServer_PutIfMatchVersion(t *testing.T) {
	t.Parallel()

	srv := newServer(t)
	cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		databrokerpb.RegisterDataBrokerServiceServer(s, srv)
	})
	client := databrokerpb.NewDataBrokerServiceClient(cc)
	ctx := t.Context()

	s := &sessionpb.Session{Id: "1", UserId: "u1"}
	res, err := databrokerpb.Put(ctx, client, s)
	require.NoError(t, err)
	firstWrite := res.GetRecords()[0]
	require.NotZero(t, firstWrite.GetVersion())

	// Someone else writes the record after we read it.
	_, err = databrokerpb.Put(ctx, client, s)
	require.NoError(t, err)

	t.Run("stale version is refused across the wire", func(t *testing.T) {
		_, err := databrokerpb.PutIfMatchVersion(ctx, client, proto.CloneOf(firstWrite))
		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assert.True(t, databrokerpb.IsRecordVersionMismatch(err), "error: %v", err)
	})

	t.Run("current version is accepted", func(t *testing.T) {
		got, err := client.Get(ctx, &databrokerpb.GetRequest{Type: firstWrite.GetType(), Id: firstWrite.GetId()})
		require.NoError(t, err)
		res, err := databrokerpb.PutIfMatchVersion(ctx, client, got.GetRecord())
		require.NoError(t, err)
		assert.Greater(t, res.GetRecords()[0].GetVersion(), got.GetRecord().GetVersion())
	})

	t.Run("version is ignored without the flag", func(t *testing.T) {
		_, err := client.Put(ctx, &databrokerpb.PutRequest{Records: []*databrokerpb.Record{proto.CloneOf(firstWrite)}})
		require.NoError(t, err)
	})
}

func TestServer_QuerySessionsByUserID(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		storageType      string
		connectionString func(t *testing.T) string
	}{
		{config.StorageInMemoryName, func(*testing.T) string { return "" }},
		{config.StorageFileName, func(t *testing.T) string { return t.TempDir() }},
		{config.StoragePostgresName, func(t *testing.T) string {
			if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
				t.Skip("Github action can not run docker on MacOS")
			}
			return testutil.StartPostgres(t)
		}},
	} {
		t.Run(tc.storageType, func(t *testing.T) {
			t.Parallel()

			srv := newServer(t)
			srv.OnConfigChange(t.Context(), config.New(&config.Options{
				DataBroker: config.DataBrokerOptions{
					StorageType:             tc.storageType,
					StorageConnectionString: tc.connectionString(t),
				},
				SharedKey: cryptutil.NewBase64Key(),
			}))
			client := databrokerpb.NewDataBrokerServiceClient(testutil.NewGRPCServer(t, func(s *grpc.Server) {
				databrokerpb.RegisterDataBrokerServiceServer(s, srv)
			}))
			ctx := t.Context()
			sessionType := protoutil.GetTypeURL(new(sessionpb.Session))

			options, err := client.GetOptions(ctx, &databrokerpb.GetOptionsRequest{Type: sessionType})
			require.NoError(t, err)
			assert.Contains(t, options.GetOptions().GetIndexableFields(), "user_id")

			_, err = databrokerpb.Put(ctx, client,
				&sessionpb.Session{Id: "s1", UserId: "u1"},
				&sessionpb.Session{Id: "s2", UserId: "u2"},
				&sessionpb.Session{Id: "s3", UserId: "u1"},
				&sessionpb.Session{Id: "s4"},
				&sessionpb.Session{Id: "s5", UserId: "u1"},
			)
			require.NoError(t, err)

			sessionsOf := func(userID string, offset, limit int64) (ids []string, totalCount int64) {
				t.Helper()
				res, err := client.Query(ctx, &databrokerpb.QueryRequest{
					Type: sessionType,
					Filter: &structpb.Struct{Fields: map[string]*structpb.Value{
						"user_id": structpb.NewStringValue(userID),
					}},
					Offset: offset,
					Limit:  limit,
				})
				require.NoError(t, err)
				for _, record := range res.GetRecords() {
					ids = append(ids, record.GetId())
				}
				return ids, res.GetTotalCount()
			}

			firstPage, totalCount := sessionsOf("u1", 0, 2)
			assert.Len(t, firstPage, 2)
			assert.Equal(t, int64(3), totalCount)
			secondPage, totalCount := sessionsOf("u1", 2, 2)
			assert.Len(t, secondPage, 1)
			assert.Equal(t, int64(3), totalCount)
			assert.ElementsMatch(t, []string{"s1", "s3", "s5"}, append(firstPage, secondPage...))

			ids, totalCount := sessionsOf("u2", 0, 10)
			assert.Equal(t, []string{"s2"}, ids)
			assert.Equal(t, int64(1), totalCount)
		})
	}
}
