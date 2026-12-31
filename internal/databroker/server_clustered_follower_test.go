package databroker_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/pomerium/pomerium/internal/databroker"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/internal/testutil/healthtest"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/health"
)

func TestClusteredFollowerServer(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		leader := databroker.NewBackendServer(telemetry.NewNoopProvider())
		leaderCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, leader)
		})
		local := databroker.NewBackendServer(telemetry.NewNoopProvider())
		follower := databroker.NewClusteredFollowerServer(telemetry.NewNoopProvider(), local, leaderCC)
		t.Cleanup(follower.Stop)
		cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, follower)
		})

		ctx := t.Context()

		res1, err := leader.ServerInfo(ctx, new(emptypb.Empty))
		assert.NoError(t, err)

		res2, err := databrokerpb.NewDataBrokerServiceClient(cc).ServerInfo(ctx, new(emptypb.Empty))
		assert.NoError(t, err)

		assert.Empty(t, cmp.Diff(res1, res2, protocmp.Transform()))
	})
	t.Run("explicit default", func(t *testing.T) {
		leader := databroker.NewBackendServer(telemetry.NewNoopProvider())
		leaderCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, leader)
		})
		local := databroker.NewBackendServer(telemetry.NewNoopProvider())
		follower := databroker.NewClusteredFollowerServer(telemetry.NewNoopProvider(), local, leaderCC)
		t.Cleanup(follower.Stop)
		cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, follower)
		})

		ctx := databrokerpb.WithOutgoingClusterRequestMode(t.Context(), databrokerpb.ClusterRequestModeDefault)

		res1, err := leader.ServerInfo(ctx, new(emptypb.Empty))
		assert.NoError(t, err)

		res2, err := databrokerpb.NewDataBrokerServiceClient(cc).ServerInfo(ctx, new(emptypb.Empty))
		assert.NoError(t, err)

		assert.Empty(t, cmp.Diff(res1, res2, protocmp.Transform()))
	})
	t.Run("leader", func(t *testing.T) {
		leader := databroker.NewBackendServer(telemetry.NewNoopProvider())
		leaderCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, leader)
		})
		local := databroker.NewBackendServer(telemetry.NewNoopProvider())
		follower := databroker.NewClusteredFollowerServer(telemetry.NewNoopProvider(), local, leaderCC)
		t.Cleanup(follower.Stop)
		cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, follower)
		})

		ctx := databrokerpb.WithOutgoingClusterRequestMode(t.Context(), databrokerpb.ClusterRequestModeLeader)

		_, err := databrokerpb.NewDataBrokerServiceClient(cc).ServerInfo(ctx, new(emptypb.Empty))
		assert.ErrorIs(t, err, databrokerpb.ErrNodeIsNotLeader)
	})
	t.Run("local", func(t *testing.T) {
		leader := databroker.NewBackendServer(telemetry.NewNoopProvider())
		leaderCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, leader)
		})
		local := databroker.NewBackendServer(telemetry.NewNoopProvider())
		follower := databroker.NewClusteredFollowerServer(telemetry.NewNoopProvider(), local, leaderCC)
		t.Cleanup(follower.Stop)
		cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, follower)
		})

		ctx := databrokerpb.WithOutgoingClusterRequestMode(t.Context(), databrokerpb.ClusterRequestModeLocal)
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			res1, err := local.ServerInfo(ctx, new(emptypb.Empty))
			assert.NoError(c, err)

			res2, err := databrokerpb.NewDataBrokerServiceClient(cc).ServerInfo(ctx, new(emptypb.Empty))
			assert.NoError(c, err)

			assert.Empty(c, cmp.Diff(res1, res2, protocmp.Transform()))
		}, time.Second*3, time.Millisecond*30)
	})
	t.Run("local write", func(t *testing.T) {
		leader := databroker.NewBackendServer(telemetry.NewNoopProvider())
		leaderCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, leader)
		})
		local := databroker.NewBackendServer(telemetry.NewNoopProvider())
		follower := databroker.NewClusteredFollowerServer(telemetry.NewNoopProvider(), local, leaderCC)
		t.Cleanup(follower.Stop)
		followerCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, follower)
		})

		ctx := databrokerpb.WithOutgoingClusterRequestMode(t.Context(), databrokerpb.ClusterRequestModeLocal)

		_, err := databrokerpb.NewDataBrokerServiceClient(followerCC).Put(ctx, &databrokerpb.PutRequest{})
		assert.ErrorIs(t, err, databrokerpb.ErrNodeIsNotLeader)
	})
	t.Run("sync", func(t *testing.T) {
		testHealthTr := healthtest.NewTrackerForTest(t)
		leader := databroker.NewBackendServer(telemetry.NewNoopProvider())
		leaderCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, leader)
		})
		local := databroker.NewBackendServer(telemetry.NewNoopProvider())

		_, err := local.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{
				databrokerpb.NewRecord(&session.Session{
					Id: "local-1",
				}),
			},
		})
		require.NoError(t, err)

		follower := databroker.NewClusteredFollowerServer(telemetry.NewNoopProvider(), local, leaderCC, databroker.WithFollowerHealthAttrs(
			healthtest.HealhAttrTest(testHealthTr.GetUUID()),
		))
		t.Cleanup(follower.Stop)

		for i := range 100 {
			_, err = databrokerpb.NewDataBrokerServiceClient(leaderCC).Put(t.Context(), &databrokerpb.PutRequest{
				Records: []*databrokerpb.Record{
					databrokerpb.NewRecord(&session.Session{
						Id: fmt.Sprintf("remote-%d", i+1),
					}),
				},
			})
			require.NoError(t, err)
		}

		assert.Eventually(t, func() bool {
			_, err := local.Get(t.Context(), &databrokerpb.GetRequest{
				Type: grpcutil.GetTypeURL(new(session.Session)),
				Id:   "remote-100",
			})
			return err == nil
		}, 10*time.Second, 10*time.Millisecond, "should sync remote records")

		_, err = local.Get(t.Context(), &databrokerpb.GetRequest{
			Type: grpcutil.GetTypeURL(new(session.Session)),
			Id:   "local-1",
		})
		assert.Equal(t, codes.NotFound, status.Code(err), "should clear local records during sync")

		assert.EventuallyWithT(t, func(collect *assert.CollectT) {
			assert.Equal(collect, []healthtest.HealthStatus{
				{
					Check:      health.DatabrokerCluster,
					Status:     health.StatusRunning,
					Attributes: []health.Attr{healthtest.HealhAttrTest(testHealthTr.GetUUID()), health.StrAttr("member", "follower")},
				},
			}, testHealthTr.GetStatuses(health.DatabrokerCluster))
		}, time.Second, time.Millisecond)

		assert.Nil(t, testHealthTr.GetErrors(health.DatabrokerCluster), "should not report an error during normal operation")
	})
	t.Run("checkpoints", func(t *testing.T) {
		leader := databroker.NewBackendServer(telemetry.NewNoopProvider())
		leaderCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, leader)
		})
		local := databroker.NewBackendServer(telemetry.NewNoopProvider())

		follower := databroker.NewClusteredFollowerServer(telemetry.NewNoopProvider(), local, leaderCC)
		follower.Stop()

		cp1 := &databrokerpb.Checkpoint{
			ServerVersion: 100,
			RecordVersion: 101,
		}
		cp2 := &databrokerpb.Checkpoint{
			ServerVersion: 200,
			RecordVersion: 201,
		}
		cp3 := &databrokerpb.Checkpoint{
			ServerVersion: 300,
			RecordVersion: 301,
		}

		leader.SetCheckpoint(t.Context(), &databrokerpb.SetCheckpointRequest{Checkpoint: cp1})
		local.SetCheckpoint(t.Context(), &databrokerpb.SetCheckpointRequest{Checkpoint: cp2})

		res, err := follower.GetCheckpoint(t.Context(), &databrokerpb.GetCheckpointRequest{})
		assert.NoError(t, err)
		assert.Empty(t, cmp.Diff(cp2, res.GetCheckpoint(), protocmp.Transform()),
			"should return the local checkpoint")

		_, err = follower.SetCheckpoint(t.Context(), &databrokerpb.SetCheckpointRequest{Checkpoint: cp3})
		assert.ErrorIs(t, err, databrokerpb.ErrSetCheckpointNotSupported,
			"should not allow setting checkpoints")
	})
	t.Run("stops streams", func(t *testing.T) {
		leader := databroker.NewBackendServer(telemetry.NewNoopProvider())
		leaderCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, leader)
		})
		local := databroker.NewBackendServer(telemetry.NewNoopProvider())
		follower := databroker.NewClusteredFollowerServer(telemetry.NewNoopProvider(), local, leaderCC)
		followerCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, follower)
		})

		c := databrokerpb.NewDataBrokerServiceClient(followerCC)
		info, err := c.ServerInfo(t.Context(), new(emptypb.Empty))
		require.NoError(t, err)
		stream, err := c.Sync(t.Context(), &databrokerpb.SyncRequest{
			ServerVersion: info.GetServerVersion(),
			RecordVersion: info.GetLatestRecordVersion(),
		})
		require.NoError(t, err)

		follower.Stop()

		res, err := stream.Recv()
		assert.Equal(t, codes.Canceled.String(), status.Code(err).String())
		assert.Nil(t, res)
	})
}
