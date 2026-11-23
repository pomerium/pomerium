package sink

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/internal/testutil"
	healthpb "github.com/pomerium/pomerium/pkg/grpc/health"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

func TestSnapshotToPb(t *testing.T) {
	t.Parallel()

	ok := &healthpb.Condition{Ok: true}
	failed := func(reason string) *healthpb.Condition {
		return &healthpb.Condition{Reason: new(reason)}
	}
	for _, tc := range []struct {
		name string
		snap healthv2.Snapshot
		want *healthpb.HealthMessage
	}{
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
			want: &healthpb.HealthMessage{
				OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_STARTING,
				OverallErr:    new("1 component(s) starting: Proxy/h4; 1 component(s) not ready: Proxy/h3"),
				Statuses: map[string]*healthpb.ComponentStatus{
					"Proxy/h1": {
						Status:      healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
						Initialized: ok, Ready: ok, Healthy: ok,
					},
					"Proxy/h2": {
						Status:      healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
						Initialized: ok, Ready: ok, Healthy: ok,
						Attributes: map[string]string{
							"ready.foo":    "bar",
							"healthy.role": "leader",
						},
					},
					"Proxy/h3": {
						Status: healthpb.HealthStatus_HEALTH_STATUS_NOT_READY, Err: new("syncing"),
						Initialized: ok, Ready: failed("syncing"), Healthy: ok,
					},
					"Proxy/h4": {
						Status: healthpb.HealthStatus_HEALTH_STATUS_STARTING, Err: new("loading"),
						Initialized: failed("loading"), Ready: failed("loading"), Healthy: ok,
					},
				},
				Required: []string{"Proxy/h1", "Proxy/h2", "Proxy/h3", "Proxy/h4"},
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
					Service:     healthv2.ServiceProxy,
					Component:   "h2",
					Initialized: condOK(),
					Ready:       condOK(),
					Healthy:     condFail("something went wrong"),
				},
				{
					Service:     healthv2.ServiceProxy,
					Component:   "h3",
					Initialized: condOK(),
					Ready:       condOK(),
					Healthy:     condOK(),
				},
			}},
			want: &healthpb.HealthMessage{
				OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_RUNNING,
				OverallErr:    new("1 component(s) not healthy: Proxy/h2"),
				Statuses: map[string]*healthpb.ComponentStatus{
					"Proxy/h1": {
						Status:      healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
						Initialized: ok, Ready: ok, Healthy: ok,
					},
					"Proxy/h2": {
						Status: healthpb.HealthStatus_HEALTH_STATUS_UNHEALTHY, Err: new("something went wrong"),
						Initialized: ok, Ready: ok, Healthy: failed("something went wrong"),
					},
					"Proxy/h3": {
						Status:      healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
						Initialized: ok, Ready: ok, Healthy: ok,
					},
				},
				Required: []string{"Proxy/h1", "Proxy/h2", "Proxy/h3"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testutil.AssertProtoEqual(t, tc.want, snapshotToPb(tc.snap))
		})
	}
}

func TestSnapshotToPbEmpty(t *testing.T) {
	t.Parallel()

	msg := snapshotToPb(healthv2.Snapshot{})
	assert.Equal(t, healthpb.OverallStatus_OVERALL_STATUS_STARTING, msg.OverallStatus)
}

func TestCheckerToPb(t *testing.T) {
	t.Parallel()

	ok := &healthpb.Condition{Ok: true}
	failed := func(reason string) *healthpb.Condition {
		return &healthpb.Condition{Reason: new(reason)}
	}
	for _, tc := range []struct {
		name   string
		status healthv2.EvalStatus
		want   *healthpb.ComponentStatus
	}{
		{
			name: "ok",
			status: healthv2.EvalStatus{
				Service:     healthv2.ServiceProxy,
				Component:   "a",
				Initialized: condOK(),
				Ready:       condOK(),
				Healthy:     condOK(),
			},
			want: &healthpb.ComponentStatus{
				Status:      healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				Initialized: ok, Ready: ok, Healthy: ok,
			},
		},
		{
			name: "starting",
			status: healthv2.EvalStatus{
				Service:     healthv2.ServiceProxy,
				Component:   "a",
				Initialized: condFail("loading"),
				Ready:       condFail("loading"),
				Healthy:     condOK(),
			},
			want: &healthpb.ComponentStatus{
				Status: healthpb.HealthStatus_HEALTH_STATUS_STARTING, Err: new("loading"),
				Initialized: failed("loading"), Ready: failed("loading"), Healthy: ok,
			},
		},
		{
			name: "not_ready",
			status: healthv2.EvalStatus{
				Service:     healthv2.ServiceProxy,
				Component:   "a",
				Initialized: condOK(),
				Ready:       condFail("syncing"),
				Healthy:     condOK(),
			},
			want: &healthpb.ComponentStatus{
				Status: healthpb.HealthStatus_HEALTH_STATUS_NOT_READY, Err: new("syncing"),
				Initialized: ok, Ready: failed("syncing"), Healthy: ok,
			},
		},
		{
			name: "unhealthy",
			status: healthv2.EvalStatus{
				Service:     healthv2.ServiceProxy,
				Component:   "a",
				Initialized: condOK(),
				Ready:       condOK(),
				Healthy:     condFail("internal error"),
			},
			want: &healthpb.ComponentStatus{
				Status:      healthpb.HealthStatus_HEALTH_STATUS_UNHEALTHY,
				Err:         new("internal error"),
				Initialized: ok, Ready: ok,
				Healthy: failed("internal error"),
			},
		},
		{
			name: "healthy_first",
			status: healthv2.EvalStatus{
				Service:     healthv2.ServiceProxy,
				Component:   "a",
				Initialized: condOK(),
				Ready:       condFail("syncing"),
				Healthy:     condFail("internal error"),
			},
			want: &healthpb.ComponentStatus{
				Status: healthpb.HealthStatus_HEALTH_STATUS_UNHEALTHY, Err: new("internal error"),
				Initialized: ok, Ready: failed("syncing"), Healthy: failed("internal error"),
			},
		},
		{
			name: "no_reason",
			status: healthv2.EvalStatus{
				Service:     healthv2.ServiceProxy,
				Component:   "a",
				Initialized: condOK(),
				Ready:       condFail(""),
				Healthy:     condOK(),
			},
			want: &healthpb.ComponentStatus{
				Status: healthpb.HealthStatus_HEALTH_STATUS_NOT_READY, Err: new(""),
				Initialized: ok, Ready: &healthpb.Condition{}, Healthy: ok,
			},
		},
		{
			name: "attributes",
			status: healthv2.EvalStatus{
				Service:     healthv2.ServiceProxy,
				Component:   "a",
				Initialized: condOK("shared", "i"),
				Ready:       condOK("role", "follower", "shared", "r"),
				Healthy:     condOK("shared", "h"),
			},
			want: &healthpb.ComponentStatus{
				Status:      healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				Initialized: ok, Ready: ok, Healthy: ok,
				Attributes: map[string]string{
					"initialized.shared": "i",
					"ready.role":         "follower",
					"ready.shared":       "r",
					"healthy.shared":     "h",
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testutil.AssertProtoEqual(t, tc.want, checkerToPb(tc.status))
		})
	}
}

func TestGRPCStream(t *testing.T) {
	t.Parallel()

	h1, h2, h3 := newSimpleEvaluator("h1"), newSimpleEvaluator("h2"), newSimpleEvaluator("h3")
	sharedKey := []byte("key")
	sink := NewGRPC(time.Millisecond, func() []byte {
		return sharedKey
	})

	m, err := healthv2.NewManager(time.Millisecond, time.Millisecond*50)
	require.NoError(t, err)
	for _, c := range []*testEvaluator{h1, h2, h3} {
		m.RegisterEvaluator(c)
	}
	m.RegisterSink(sink)
	runManager(t, m)
	require.Eventually(t, func() bool { return m.Snapshot().Ready() }, time.Second, time.Millisecond)

	cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		healthpb.RegisterHealthNotifierServer(s, sink)
	}, grpc.WithStreamInterceptor(grpcutil.WithStreamSignedJWT(func() []byte { return sharedKey })))
	streams := make([]grpc.ServerStreamingClient[healthpb.HealthMessage], 2)
	for i := range streams {
		var err error
		streams[i], err = healthpb.NewHealthNotifierClient(cc).SyncHealth(t.Context(), &healthpb.HealthStreamRequest{})
		require.NoError(t, err)
	}

	ok := &healthpb.Condition{Ok: true}
	runningPb := func() *healthpb.ComponentStatus {
		return &healthpb.ComponentStatus{Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING, Initialized: ok, Ready: ok, Healthy: ok}
	}
	initial := &healthpb.HealthMessage{
		OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_RUNNING,
		Statuses: map[string]*healthpb.ComponentStatus{
			"Proxy/h1": runningPb(),
			"Proxy/h2": runningPb(),
			"Proxy/h3": runningPb(),
		},
		Required: []string{"Proxy/h1", "Proxy/h2", "Proxy/h3"},
	}
	for _, s := range streams {
		msg, err := s.Recv()
		require.NoError(t, err)
		testutil.AssertProtoEqual(t, initial, msg)
	}

	h2.set(condOK(), condFail("something went wrong"))
	want := &healthpb.HealthMessage{
		OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_RUNNING,
		OverallErr:    new("1 component(s) not healthy: Proxy/h2"),
		Statuses: map[string]*healthpb.ComponentStatus{
			"Proxy/h1": runningPb(),
			"Proxy/h2": {
				Status: healthpb.HealthStatus_HEALTH_STATUS_UNHEALTHY, Err: new("something went wrong"),
				Initialized: ok, Ready: ok, Healthy: &healthpb.Condition{Reason: new("something went wrong")},
			},
			"Proxy/h3": runningPb(),
		},
		Required: []string{"Proxy/h1", "Proxy/h2", "Proxy/h3"},
	}
	for _, s := range streams {
		for {
			msg, err := s.Recv()
			require.NoError(t, err)
			if proto.Equal(want, msg) {
				break
			}
			testutil.AssertProtoEqual(t, initial, msg, "only the previous state may be repeated")
		}
	}
}

func TestGRPCSecure(t *testing.T) {
	t.Parallel()

	sink := NewGRPC(time.Millisecond, func() []byte {
		return []byte("key")
	})
	cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		healthpb.RegisterHealthNotifierServer(s, sink)
	}, grpc.WithStreamInterceptor(grpcutil.WithStreamSignedJWT(func() []byte { return []byte("wrong") })))

	stream, err := healthpb.NewHealthNotifierClient(cc).SyncHealth(t.Context(), &healthpb.HealthStreamRequest{})
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
}
