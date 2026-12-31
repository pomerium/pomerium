package databrokerutil

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/internal/telemetry"
)

func TestSyncerConfigMetrics(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	provider := telemetry.CombineProviders(noop.NewTracerProvider(),
		sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))

	t.Run("created from the telemetry provider", func(t *testing.T) {
		cfg := getSyncerConfig(WithSyncerTelemetryProvider(provider))
		cfg.metrics.SyncTotal.Add(t.Context(), 1)

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &rm))
		require.Len(t, rm.ScopeMetrics, 1)
		assert.Equal(t, "syncer", rm.ScopeMetrics[0].Scope.Name)
		require.Len(t, rm.ScopeMetrics[0].Metrics, 1)
		assert.Equal(t, "databroker.syncer.sync.total", rm.ScopeMetrics[0].Metrics[0].Name)
	})

	t.Run("explicit metrics take precedence", func(t *testing.T) {
		m := new(SyncerMetrics)
		assert.Same(t, m, getSyncerConfig(WithSyncerMetrics(m), WithSyncerTelemetryProvider(provider)).metrics)
	})
}
