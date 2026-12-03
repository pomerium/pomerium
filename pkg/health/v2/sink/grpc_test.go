package sink

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	healthpb "github.com/pomerium/pomerium/pkg/grpc/health"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

func TestSnapshotToPb(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		snap healthv2.Snapshot
		want *healthpb.HealthMessageV2
	}{
		{
			name: "empty",
			snap: healthv2.Snapshot{},
			want: &healthpb.HealthMessageV2{
				Message: &healthpb.HealthMessageV2_Update{
					Update: &healthpb.StatusUpdate{},
				},
			},
		},
		{
			name: "starting",
			snap: healthv2.Snapshot{Results: []healthv2.EvalStatus{
				{
					Service:     healthv2.ServiceProxy,
					Component:   "h1",
					Initialized: condOK(),
					Ready:       condOK(),
					Healthy:     condOK(),
				},
				{
					Service:     healthv2.ServiceProxy,
					Component:   "h2",
					Initialized: condOK(),
					Ready:       condOK("foo", "bar"),
					Healthy:     condOK("role", "leader"),
				},
				{
					Service:     healthv2.ServiceProxy,
					Component:   "h3",
					Initialized: condOK(),
					Ready:       condFail("syncing"),
					Healthy:     condOK(),
				},
				{
					Service:     healthv2.ServiceProxy,
					Component:   "h4",
					Initialized: condFail("loading"),
					Ready:       condOK(),
					Healthy:     condOK(),
				},
			}},
			want: &healthpb.HealthMessageV2{
				Message: &healthpb.HealthMessageV2_Update{
					Update: &healthpb.StatusUpdate{
						Statuses: []*healthpb.Component{
							{
								ServiceId: "Proxy",
								Component: "h1",
								Cond: &healthpb.HealthConditionV2{
									Initialized: true,
									Ready:       true,
									Healthy:     true,
								},
							},
							{
								ServiceId: "Proxy",
								Component: "h2",
								Cond: &healthpb.HealthConditionV2{
									Initialized: true,
									Ready:       true,
									Healthy:     true,
								},
							},
							{
								ServiceId: "Proxy",
								Component: "h3",
								Cond: &healthpb.HealthConditionV2{
									Initialized: true,
									Ready:       false,
									ReadyReason: "syncing",
									Healthy:     true,
								},
							},
							{
								ServiceId: "Proxy",
								Component: "h4",
								Cond: &healthpb.HealthConditionV2{
									Initialized:        false,
									InitializingReason: "loading",
									Ready:              true,
									Healthy:            true,
								},
							},
						},
					},
				},
			},
		},
		{
			name: "unhealthy",
			snap: healthv2.Snapshot{Results: []healthv2.EvalStatus{
				{
					Service:     healthv2.ServiceProxy,
					Component:   "h1",
					Initialized: condOK(),
					Ready:       condOK(),
					Healthy:     condOK(),
				},
				{
					Service:     healthv2.ServiceAuthorize,
					Component:   "h2",
					Initialized: condOK(),
					Ready:       condFail("syncing"),
					Healthy:     condFail("something went wrong"),
				},
			}},
			want: &healthpb.HealthMessageV2{
				Message: &healthpb.HealthMessageV2_Update{
					Update: &healthpb.StatusUpdate{
						Statuses: []*healthpb.Component{
							{
								ServiceId: "Proxy",
								Component: "h1",
								Cond: &healthpb.HealthConditionV2{
									Initialized: true,
									Ready:       true,
									Healthy:     true,
								},
							},
							{
								ServiceId: "Authorize",
								Component: "h2",
								Cond: &healthpb.HealthConditionV2{
									Initialized:   true,
									Ready:         false,
									ReadyReason:   "syncing",
									Healthy:       false,
									HealthyReason: "something went wrong",
								},
							},
						},
					},
				},
			},
		},
	} {
		testutil.AssertProtoEqual(t, tc.want, snapshotToPbV2(tc.snap), tc.name)
	}
}

func TestGRPC(t *testing.T) {
	t.Parallel()

	key := cryptutil.NewKey()
	sharedKey := func() []byte { return key }

	newSink := func(t *testing.T, batchWindow time.Duration) (*GRPC, healthpb.HealthNotifierV2Client) {
		sink := NewGRPC(batchWindow, sharedKey)
		sink.Run()
		cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			healthpb.RegisterHealthNotifierV2Server(s, sink)
		}, grpc.WithStreamInterceptor(grpcutil.WithStreamSignedJWT(sharedKey)))
		return sink, healthpb.NewHealthNotifierV2Client(cc)
	}

	connect := func(t *testing.T, client healthpb.HealthNotifierV2Client) grpc.ServerStreamingClient[healthpb.HealthMessageV2] {
		stream, err := client.SyncHealthV2(t.Context(), &healthpb.HealthStreamRequestV2{})
		require.NoError(t, err)
		return stream
	}

	recv := func(t *testing.T, stream grpc.ServerStreamingClient[healthpb.HealthMessageV2]) *healthpb.HealthMessageV2 {
		msg, err := stream.Recv()
		require.NoError(t, err)
		return msg
	}

	t.Run("protocol ordering", func(t *testing.T) {
		t.Parallel()
		// run this in a bubble, so we don't have any heartbeat or batching interfere with expected order
		synctest.Test(t, func(t *testing.T) {
			sink, client := newSink(t, time.Millisecond)
			stream := connect(t, client)

			assert.NotNil(t, recv(t, stream).GetInit())
			testutil.AssertProtoEqual(t, snapshotToPbV2(healthv2.Snapshot{}), recv(t, stream))

			snap := snapshotOf(
				starting(healthv2.ServiceControlPlane, "foo"),
				healthy(healthv2.ServiceControlPlane, "bar"),
			)
			sink.Notify(snap)
			testutil.AssertProtoEqual(t, snapshotToPbV2(snap), recv(t, stream))

			snap = snapshotOf(
				healthy(healthv2.ServiceControlPlane, "foo"),
				healthy(healthv2.ServiceControlPlane, "bar"),
			)
			sink.Notify(snap)
			testutil.AssertProtoEqual(t, snapshotToPbV2(snap), recv(t, stream))

			snap = snapshotOf(
				notReady(healthv2.ServiceControlPlane, "foo"),
				unhealthy(healthv2.ServiceControlPlane, "bar"),
			)
			sink.Notify(snap)
			testutil.AssertProtoEqual(t, snapshotToPbV2(snap), recv(t, stream))

			sink.Shutdown(t.Context())
			assert.NotNil(t, recv(t, stream).GetTerm())
		})
	})

	t.Run("batching", func(t *testing.T) {
		t.Parallel()
		// run this in a bubble, so we don't have any heartbeat or batching interfere with expected order
		synctest.Test(t, func(t *testing.T) {
			batchWindow := time.Millisecond * 100
			sink, client := newSink(t, batchWindow)
			stream := connect(t, client)

			assert.NotNil(t, recv(t, stream).GetInit())
			testutil.AssertProtoEqual(t, snapshotToPbV2(healthv2.Snapshot{}), recv(t, stream))

			sink.Notify(snapshotOf(
				starting(healthv2.ServiceControlPlane, "foo"),
			))
			sink.Notify(snapshotOf(
				notReady(healthv2.ServiceControlPlane, "foo"),
			))
			last := snapshotOf(
				healthy(healthv2.ServiceControlPlane, "foo"),
			)
			sink.Notify(last)
			testutil.AssertProtoEqual(t, snapshotToPbV2(last), recv(t, stream))

			sink.Shutdown(t.Context())
			assert.NotNil(t, recv(t, stream).GetTerm())
		})
	})

	t.Run("subscribers", func(t *testing.T) {
		t.Parallel()
		// run this in a bubble, so we don't have any heartbeat or batching interfere with expected order
		synctest.Test(t, func(t *testing.T) {
			sink, client := newSink(t, time.Millisecond)
			stream1 := connect(t, client)

			assert.NotNil(t, recv(t, stream1).GetInit())
			testutil.AssertProtoEqual(t, snapshotToPbV2(healthv2.Snapshot{}), recv(t, stream1))

			snap := snapshotOf(
				healthy(healthv2.ServiceControlPlane, "foo"),
			)
			sink.Notify(snap)
			testutil.AssertProtoEqual(t, snapshotToPbV2(snap), recv(t, stream1))

			stream2 := connect(t, client)
			assert.NotNil(t, recv(t, stream2).GetInit())
			testutil.AssertProtoEqual(t, snapshotToPbV2(snap), recv(t, stream2))

			snap = snapshotOf(
				unhealthy(healthv2.ServiceControlPlane, "foo"),
			)
			sink.Notify(snap)
			testutil.AssertProtoEqual(t, snapshotToPbV2(snap), recv(t, stream1))
			testutil.AssertProtoEqual(t, snapshotToPbV2(snap), recv(t, stream2))

			sink.Shutdown(t.Context())
			assert.NotNil(t, recv(t, stream1).GetTerm())
			assert.NotNil(t, recv(t, stream2).GetTerm())
		})
	})
}

func TestGRPCSecure(t *testing.T) {
	t.Parallel()

	key, wrong := cryptutil.NewKey(), cryptutil.NewKey()
	sink := NewGRPC(time.Millisecond, func() []byte { return key })
	cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		healthpb.RegisterHealthNotifierV2Server(s, sink)
	}, grpc.WithStreamInterceptor(grpcutil.WithStreamSignedJWT(func() []byte { return wrong })))

	stream, err := healthpb.NewHealthNotifierV2Client(cc).SyncHealthV2(t.Context(), &healthpb.HealthStreamRequestV2{})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
}
