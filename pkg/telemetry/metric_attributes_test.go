package telemetry_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/pkg/telemetry"
)

func TestWithMetricAttributes(t *testing.T) {
	t.Parallel()

	// use delta temporality so that each collection only has the latest attributes
	reader := sdkmetric.NewManualReader(sdkmetric.WithTemporalitySelector(
		func(sdkmetric.InstrumentKind) metricdata.Temporality { return metricdata.DeltaTemporality }))
	attrs := attribute.NewSet()
	p := telemetry.WithMetricAttributes(telemetry.CombineProviders(noop.NewTracerProvider(),
		sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))), func() attribute.Set { return attrs })
	m := p.Meter("test")

	i64Counter, err := m.Int64Counter("i64.counter")
	require.NoError(t, err)
	i64UpDownCounter, err := m.Int64UpDownCounter("i64.updowncounter")
	require.NoError(t, err)
	i64Histogram, err := m.Int64Histogram("i64.histogram")
	require.NoError(t, err)
	i64Gauge, err := m.Int64Gauge("i64.gauge")
	require.NoError(t, err)
	f64Counter, err := m.Float64Counter("f64.counter")
	require.NoError(t, err)
	f64UpDownCounter, err := m.Float64UpDownCounter("f64.updowncounter")
	require.NoError(t, err)
	f64Histogram, err := m.Float64Histogram("f64.histogram")
	require.NoError(t, err)
	f64Gauge, err := m.Float64Gauge("f64.gauge")
	require.NoError(t, err)

	extra := metric.WithAttributes(attribute.String("extra", "x"))
	i64Callback := metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
		o.Observe(1, extra)
		return nil
	})
	f64Callback := metric.WithFloat64Callback(func(_ context.Context, o metric.Float64Observer) error {
		o.Observe(1, extra)
		return nil
	})
	_, err = m.Int64ObservableCounter("i64.observable_counter", i64Callback)
	require.NoError(t, err)
	_, err = m.Int64ObservableUpDownCounter("i64.observable_updowncounter", i64Callback)
	require.NoError(t, err)
	_, err = m.Int64ObservableGauge("i64.observable_gauge", i64Callback,
		metric.WithDescription("description"), metric.WithUnit("By"))
	require.NoError(t, err)
	_, err = m.Float64ObservableCounter("f64.observable_counter", f64Callback)
	require.NoError(t, err)
	_, err = m.Float64ObservableUpDownCounter("f64.observable_updowncounter", f64Callback)
	require.NoError(t, err)
	_, err = m.Float64ObservableGauge("f64.observable_gauge", f64Callback)
	require.NoError(t, err)

	i64Registered, err := m.Int64ObservableGauge("i64.registered")
	require.NoError(t, err)
	f64Registered, err := m.Float64ObservableGauge("f64.registered")
	require.NoError(t, err)
	_, err = m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		o.ObserveInt64(i64Registered, 1, extra)
		o.ObserveFloat64(f64Registered, 1, extra)
		return nil
	}, i64Registered, f64Registered)
	require.NoError(t, err)

	collect := func() map[string]metricdata.Metrics {
		ctx := t.Context()
		i64Counter.Add(ctx, 1, extra)
		i64UpDownCounter.Add(ctx, 1, extra)
		i64Histogram.Record(ctx, 1, extra)
		i64Gauge.Record(ctx, 1, extra)
		f64Counter.Add(ctx, 1, extra)
		f64UpDownCounter.Add(ctx, 1, extra)
		f64Histogram.Record(ctx, 1, extra)
		f64Gauge.Record(ctx, 1, extra)

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(ctx, &rm))
		require.Len(t, rm.ScopeMetrics, 1)
		metrics := map[string]metricdata.Metrics{}
		for _, m := range rm.ScopeMetrics[0].Metrics {
			metrics[m.Name] = m
		}
		require.Len(t, metrics, 16)
		return metrics
	}

	for _, tc := range []struct {
		name   string
		attrs  []attribute.KeyValue
		expect []attribute.KeyValue
	}{
		{"none", nil, []attribute.KeyValue{attribute.String("extra", "x")}},
		{
			"added",
			[]attribute.KeyValue{attribute.String("node-id", "1")},
			[]attribute.KeyValue{attribute.String("extra", "x"), attribute.String("node-id", "1")},
		},
		{
			"changed",
			[]attribute.KeyValue{attribute.String("node-id", "2")},
			[]attribute.KeyValue{attribute.String("extra", "x"), attribute.String("node-id", "2")},
		},
		{
			"measurement takes precedence",
			[]attribute.KeyValue{attribute.String("extra", "y")},
			[]attribute.KeyValue{attribute.String("extra", "x")},
		},
	} {
		attrs = attribute.NewSet(tc.attrs...)
		metrics := collect()
		for name, m := range metrics {
			sets := dataPointAttributes(t, m.Data)
			if assert.Len(t, sets, 1, "%s: %s", tc.name, name) {
				assert.ElementsMatch(t, tc.expect, sets[0].ToSlice(), "%s: %s", tc.name, name)
			}
		}
		assert.Equal(t, "description", metrics["i64.observable_gauge"].Description)
		assert.Equal(t, "By", metrics["i64.observable_gauge"].Unit)
	}
}

func dataPointAttributes(t *testing.T, data metricdata.Aggregation) (sets []attribute.Set) {
	t.Helper()
	switch data := data.(type) {
	case metricdata.Sum[int64]:
		for _, p := range data.DataPoints {
			sets = append(sets, p.Attributes)
		}
	case metricdata.Sum[float64]:
		for _, p := range data.DataPoints {
			sets = append(sets, p.Attributes)
		}
	case metricdata.Gauge[int64]:
		for _, p := range data.DataPoints {
			sets = append(sets, p.Attributes)
		}
	case metricdata.Gauge[float64]:
		for _, p := range data.DataPoints {
			sets = append(sets, p.Attributes)
		}
	case metricdata.Histogram[int64]:
		for _, p := range data.DataPoints {
			sets = append(sets, p.Attributes)
		}
	case metricdata.Histogram[float64]:
		for _, p := range data.DataPoints {
			sets = append(sets, p.Attributes)
		}
	default:
		require.Failf(t, "unexpected aggregation", "%T", data)
	}
	return sets
}
