package health

import (
	"fmt"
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
)

func ConnFromServer(t *testing.T, srv *GRPCStreamProvider, sharedKey []byte) *grpc.ClientConn {
	t.Helper()
	cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		healthpb.RegisterHealthNotifierServer(s, srv)
	}, grpc.WithStreamInterceptor(grpcutil.WithStreamSignedJWT(func() []byte { return sharedKey })))
	return cc
}

func TestGrpcStream(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h1, h2, h3 := Check("h1"), Check("h2"), Check("h3")
		fmt.Println(h1, h2, h3)
		sharedKey := cryptutil.NewKey()
		mgr := NewManager()
		g := NewGRPCStreamProvider(t.Context(), mgr, time.Millisecond, sharedKey, WithExpectedChecks(
			h1, h2, h3,
		))
		mgr.Register(ProviderGRPCStream, g)
		cc := ConnFromServer(t, g, sharedKey)

		client1 := healthpb.NewHealthNotifierClient(cc)
		client2 := healthpb.NewHealthNotifierClient(cc)

		sc1, err := client1.SyncHealth(t.Context(), &healthpb.HealthStreamRequest{})
		require.NoError(t, err)

		sc2, err := client2.SyncHealth(t.Context(), &healthpb.HealthStreamRequest{})
		require.NoError(t, err)

		firstMessage := &healthpb.HealthMessage{
			OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_STARTING,
			OverallErr:    new("3 component(s) not started: h1,h2,h3"),
			Required:      []string{"h1", "h2", "h3"},
		}

		msg1, err := sc1.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg1)
		testutil.AssertProtoEqual(t, firstMessage, msg1)
		msg2, err := sc2.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg2)
		testutil.AssertProtoEqual(t, firstMessage, msg2)

		mgr.ReportStatus(h1, StatusRunning)
		mgr.ReportStatus(h2, StatusRunning, StrAttr("foo", "bar"))
		secondMsg := &healthpb.HealthMessage{
			OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_STARTING,
			OverallErr:    new("1 component(s) not started: h3"),
			Statuses: map[string]*healthpb.ComponentStatus{
				"h1": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				},
				"h2": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
					Attributes: map[string]string{
						"foo": "bar",
					},
				},
			},
			Required: []string{"h1", "h2", "h3"},
		}
		msg1, err = sc1.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg1)
		testutil.AssertProtoEqual(t, secondMsg, msg1)
		msg2, err = sc2.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg2)
		testutil.AssertProtoEqual(t, secondMsg, msg2)

		mgr.ReportError(h2, fmt.Errorf("something went wrong"))
		mgr.ReportStatus(h3, StatusRunning)

		thirdMsg := &healthpb.HealthMessage{
			OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_RUNNING,
			OverallErr:    new("1 component(s) not healthy: h2"),
			Statuses: map[string]*healthpb.ComponentStatus{
				"h1": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				},
				"h2": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
					Err:    new("something went wrong"),
				},
				"h3": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				},
			},
			Required: []string{"h1", "h2", "h3"},
		}

		msg1, err = sc1.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg1)
		testutil.AssertProtoEqual(t, thirdMsg, msg1)
		msg2, err = sc2.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg2)
		testutil.AssertProtoEqual(t, thirdMsg, msg2)

		mgr.ReportStatus(h2, StatusRunning)

		fourthMessage := &healthpb.HealthMessage{
			OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_RUNNING,
			Statuses: map[string]*healthpb.ComponentStatus{
				"h1": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				},
				"h2": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				},
				"h3": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				},
			},
			Required: []string{"h1", "h2", "h3"},
		}

		msg1, err = sc1.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg1)
		testutil.AssertProtoEqual(t, fourthMessage, msg1)
		msg2, err = sc2.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg2)
		testutil.AssertProtoEqual(t, fourthMessage, msg2)

		mgr.ReportStatus(h1, StatusTerminating)

		fifthMessage := &healthpb.HealthMessage{
			OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_TERMINATING,
			Statuses: map[string]*healthpb.ComponentStatus{
				"h1": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_TERMINATING,
				},
				"h2": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				},
				"h3": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				},
			},
			Required: []string{"h1", "h2", "h3"},
		}

		msg1, err = sc1.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg1)
		testutil.AssertProtoEqual(t, fifthMessage, msg1)
		msg2, err = sc2.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg2)
		testutil.AssertProtoEqual(t, fifthMessage, msg2)
		mgr.ReportError(h3, fmt.Errorf("not terminating"))

		sixthMessage := &healthpb.HealthMessage{
			OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_TERMINATING,
			OverallErr:    new("1 component(s) not healthy: h3"),
			Statuses: map[string]*healthpb.ComponentStatus{
				"h1": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_TERMINATING,
				},
				"h2": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
				},
				"h3": {
					Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
					Err:    new("not terminating"),
				},
			},
			Required: []string{"h1", "h2", "h3"},
		}

		msg1, err = sc1.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg1)
		testutil.AssertProtoEqual(t, sixthMessage, msg1)
		msg2, err = sc2.Recv()
		assert.NoError(t, err)
		assert.NotNil(t, msg2)
		testutil.AssertProtoEqual(t, sixthMessage, msg2)
	})
}

func TestConvert(t *testing.T) {
	type tc struct {
		contents map[Check]*Record
		required []Check
		expected *healthpb.HealthMessage
	}

	tcs := []tc{
		{
			contents: map[Check]*Record{
				"h1": newRecord(StatusRunning, nil, []Attr{{Key: "foo", Value: "bar"}}),
			},
			required: []Check{},
			expected: &healthpb.HealthMessage{
				OverallStatus: healthpb.OverallStatus_OVERALL_STATUS_RUNNING,
				Statuses: map[string]*healthpb.ComponentStatus{
					"h1": {
						Status: healthpb.HealthStatus_HEALTH_STATUS_RUNNING,
						Attributes: map[string]string{
							"foo": "bar",
						},
					},
				},
			},
		},
	}

	for _, tc := range tcs {
		msg := ConvertRecordsToPb(tc.contents, tc.required)
		testutil.AssertProtoEqual(t, tc.expected, msg)
	}
}
