package databroker_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/pomerium/pomerium/internal/databroker"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/internal/testutil"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
)

func TestClusteredFollowerServerMetrics(t *testing.T) {
	t.Parallel()

	const (
		serverVersionName = "databroker.clustered_follower.server_version"
		recordVersionName = "databroker.clustered_follower.record_version"
	)

	reader := sdkmetric.NewManualReader()
	provider := telemetry.CombineProviders(noop.NewTracerProvider(),
		sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	collect := func() map[string]float64 {
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &rm))
		values := map[string]float64{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if g, ok := m.Data.(metricdata.Gauge[float64]); ok && len(g.DataPoints) > 0 {
					values[m.Name] = g.DataPoints[0].Value
				}
			}
		}
		return values
	}

	leader := databroker.NewBackendServer(telemetry.NewNoopProvider())
	t.Cleanup(leader.Stop)
	leaderCC := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		databrokerpb.RegisterDataBrokerServiceServer(s, leader)
	})
	local := databroker.NewBackendServer(telemetry.NewNoopProvider())
	t.Cleanup(local.Stop)

	put := func(id string) {
		_, err := leader.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{databrokerpb.NewRecord(&session.Session{Id: id})},
		})
		require.NoError(t, err)
	}
	assertMatchesLeader := func(msg string) {
		t.Helper()
		info, err := leader.ServerInfo(t.Context(), new(emptypb.Empty))
		require.NoError(t, err)
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			assert.Equal(c, map[string]float64{
				serverVersionName: float64(info.GetServerVersion()),
				recordVersionName: float64(info.GetLatestRecordVersion()),
			}, collect())
		}, 10*time.Second, 10*time.Millisecond, msg)
	}

	put("s1")
	follower := databroker.NewClusteredFollowerServer(provider, local, leaderCC)
	assertMatchesLeader("should report the versions from the initial sync")

	put("s2")
	assertMatchesLeader("should report new record versions")

	_, err := leader.Clear(t.Context(), new(emptypb.Empty))
	require.NoError(t, err)
	put("s3")
	assertMatchesLeader("should report the new server version after a reset")

	follower.Stop()
	assert.Empty(t, collect(), "should stop reporting once the follower is stopped")

	// a restarted follower resumes from the stored checkpoint
	follower = databroker.NewClusteredFollowerServer(provider, local, leaderCC)
	t.Cleanup(follower.Stop)
	assertMatchesLeader("should report the stored checkpoint")
}
