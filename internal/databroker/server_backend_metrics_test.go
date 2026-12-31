package databroker_test

import (
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/databroker"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/internal/testutil"
)

func TestStorageMetricsNodeID(t *testing.T) {
	t.Parallel()

	t.Run("file", func(t *testing.T) {
		t.Parallel()
		testStorageMetricsNodeID(t, config.StorageFileName, "file://"+t.TempDir())
	})
	t.Run("in-memory", func(t *testing.T) {
		t.Parallel()
		testStorageMetricsNodeID(t, config.StorageInMemoryName, "")
	})
	t.Run("postgres", func(t *testing.T) {
		t.Parallel()
		if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
			t.Skip("Github action can not run docker on MacOS")
		}
		testStorageMetricsNodeID(t, config.StoragePostgresName, testutil.StartPostgres(t))
	})
}

func testStorageMetricsNodeID(t *testing.T, storageType, storageConnectionString string) {
	t.Helper()

	reader := sdkmetric.NewManualReader()
	provider := telemetry.CombineProviders(noop.NewTracerProvider(),
		sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))

	newConfig := func(nodeID string) *config.Config {
		cfg := config.New(config.NewDefaultOptions())
		cfg.Options.DataBroker.StorageType = storageType
		cfg.Options.DataBroker.StorageConnectionString = storageConnectionString
		if nodeID != "" {
			cfg.Options.DataBroker.ClusterNodeID = null.StringFrom(nodeID)
			cfg.Options.DataBroker.ClusterLeaderID = null.StringFrom(nodeID)
			cfg.Options.DataBroker.ClusterNodes = config.DataBrokerClusterNodes{
				{ID: nodeID, GRPCAddress: "http://127.0.0.1:1"},
			}
		}
		return cfg
	}

	local := databroker.NewBackendServer(provider)
	t.Cleanup(local.Stop)
	srv := databroker.NewClusteredServer(telemetry.NewNoopProvider(), local, newConfig("node-1"))
	t.Cleanup(srv.Stop)

	// nodeIDs returns the distinct node ids of all the storage gauges, which
	// unlike counters only report the latest attributes
	nodeIDs := func() []string {
		_, err := local.ListTypes(t.Context(), new(emptypb.Empty))
		require.NoError(t, err)
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &rm))
		seen := map[string]struct{}{}
		add := func(attrs attribute.Set) {
			v, _ := attrs.Value("node-id")
			seen[v.AsString()] = struct{}{}
		}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				switch data := m.Data.(type) {
				case metricdata.Gauge[int64]:
					for _, p := range data.DataPoints {
						add(p.Attributes)
					}
				case metricdata.Gauge[float64]:
					for _, p := range data.DataPoints {
						add(p.Attributes)
					}
				}
			}
		}
		var ids []string
		for id := range seen {
			ids = append(ids, id)
		}
		return ids
	}

	assert.Equal(t, []string{"node-1"}, nodeIDs())
	srv.OnConfigChange(t.Context(), newConfig("node-2"))
	assert.Equal(t, []string{"node-2"}, nodeIDs(), "should update an existing backend")
	srv.OnConfigChange(t.Context(), newConfig(""))
	assert.Equal(t, []string{""}, nodeIDs(), "should be removed when not clustered")
}
