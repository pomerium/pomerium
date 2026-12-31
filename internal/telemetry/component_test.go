package telemetry_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/internal/telemetry"
)

func TestLogger(t *testing.T) {
	t.Parallel()
	t.Run("handles duplicate attributes", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		logger := zerolog.New(&buf)
		ctx := logger.WithContext(t.Context())
		component := telemetry.NewComponent(telemetry.NewNoopProvider(), zerolog.InfoLevel, "test-component",
			attribute.String("a", "1"), attribute.String("a", "2"))
		component.Logger(ctx, attribute.String("a", "3")).Info().Msg("test")
		assert.Equal(t, `{"level":"info","component":"test-component","a":"3","message":"test"}`+"\n", buf.String())
	})
}

func TestComponentMetrics(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	provider := telemetry.CombineProviders(tracenoop.NewTracerProvider(),
		sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))

	// components with the same name share the same series
	for range 2 {
		c := telemetry.NewComponent(provider, zerolog.TraceLevel, "test")
		_, op := c.Start(t.Context(), "Op")
		op.Complete()
		_, op = c.Start(t.Context(), "Op")
		_ = op.Failure(errors.New("failed"))
		_, _ = c.Active(t.Context(), "active")
	}

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &rm))
	require.Len(t, rm.ScopeMetrics, 1)
	assert.Equal(t, "test", rm.ScopeMetrics[0].Scope.Name)

	values := map[string]int64{}
	for _, m := range rm.ScopeMetrics[0].Metrics {
		switch data := m.Data.(type) {
		case metricdata.Sum[int64]:
			require.Len(t, data.DataPoints, 1, m.Name)
			values[m.Name] = data.DataPoints[0].Value
		case metricdata.Gauge[int64]:
			require.Len(t, data.DataPoints, 1, m.Name)
			values[m.Name] = data.DataPoints[0].Value
		case metricdata.Histogram[float64]:
			require.Len(t, data.DataPoints, 1, m.Name)
			assert.Equal(t, "s", m.Unit)
			values[m.Name] = int64(data.DataPoints[0].Count)
		}
	}
	assert.Equal(t, map[string]int64{
		"test.Op.calls":     4,
		"test.Op.duration":  4,
		"test.Op.successes": 2,
		"test.Op.failures":  2,
		"test.active":       1,
	}, values)
}
