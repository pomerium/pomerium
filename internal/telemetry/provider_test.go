package telemetry_test

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

func TestCombineProviders(t *testing.T) {
	t.Parallel()

	spans := tracetest.NewSpanRecorder()
	reader := sdkmetric.NewManualReader()
	p := telemetry.CombineProviders(
		sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)),
		sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)),
	)

	_, span := p.Tracer("test").Start(t.Context(), "span")
	span.End()
	require.Len(t, spans.Ended(), 1)
	assert.Equal(t, "span", spans.Ended()[0].Name())

	counter, err := p.Meter("test").Int64Counter("counter")
	require.NoError(t, err)
	counter.Add(t.Context(), 1)
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &rm))
	require.Len(t, rm.ScopeMetrics, 1)
	require.Len(t, rm.ScopeMetrics[0].Metrics, 1)
	assert.Equal(t, "counter", rm.ScopeMetrics[0].Metrics[0].Name)
}

func TestNoopProvider(t *testing.T) {
	t.Parallel()

	p := telemetry.NewNoopProvider()

	_, span := p.Tracer("test").Start(t.Context(), "span")
	assert.False(t, span.IsRecording())
	assert.False(t, span.SpanContext().IsValid())
	span.End()

	counter, err := p.Meter("test").Int64Counter("counter")
	require.NoError(t, err)
	assert.False(t, counter.Enabled(t.Context()))
	counter.Add(t.Context(), 1)
}

func TestNewProvider(t *testing.T) {
	t.Parallel()

	t.Run("without trace context", func(t *testing.T) {
		t.Parallel()

		_, span := telemetry.NewProvider(t.Context(), "test").Tracer("test").Start(t.Context(), "span")
		assert.False(t, span.IsRecording())
	})

	t.Run("with trace context", func(t *testing.T) {
		t.Parallel()

		ctx := trace.NewContext(t.Context(), trace.NoopClient{})
		_, _, line, _ := runtime.Caller(0)
		p := telemetry.NewProvider(ctx, "Test Service")
		_, span := p.Tracer("test").Start(ctx, "span")
		defer span.End()

		require.Implements(t, (*sdktrace.ReadOnlySpan)(nil), span)
		attrs := span.(sdktrace.ReadOnlySpan).Resource().Set()
		name, _ := attrs.Value("service.name")
		assert.Equal(t, "Test Service", name.AsString())
		createdAt, _ := attrs.Value("provider.created_at")
		assert.Regexp(t, fmt.Sprintf(`provider_test\.go:%d$`, line+1), createdAt.AsString(),
			"should be the caller of NewProvider")
	})
}
