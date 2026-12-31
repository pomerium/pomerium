package orderedkv_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/pkg/storage/file"
)

func TestMetricsUseTelemetryProvider(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	backend := file.New(telemetry.CombineProviders(noop.NewTracerProvider(),
		sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))), "memory://")
	t.Cleanup(func() { _ = backend.Close() })
	_, err := backend.ListTypes(t.Context())
	require.NoError(t, err)

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &rm))
	var names []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			names = append(names, m.Name)
		}
	}
	assert.Contains(t, names, "storage.pebble.disk_space_usage", "should include observable gauges")
	assert.Contains(t, names, "storage.pebble.ListTypes.calls", "should include operation metrics")
}
