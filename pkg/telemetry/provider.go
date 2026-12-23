package telemetry

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	oteltrace "go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

// A Provider is both a TracerProvider and a MeterProvider.
type Provider interface {
	oteltrace.TracerProvider
	metric.MeterProvider
}

type provider struct {
	oteltrace.TracerProvider
	metric.MeterProvider
}

// NewProvider creates a new Provider for the given service name. Traces are
// recorded using a new TracerProvider created with [trace.NewTracerProvider],
// and metrics are recorded using the global MeterProvider.
func NewProvider(ctx context.Context, serviceName string, opts ...sdktrace.TracerProviderOption) Provider {
	return CombineProviders(
		trace.NewTracerProviderWithCallerSkip(ctx, serviceName, 1, opts...),
		otel.GetMeterProvider(),
	)
}

// CombineProviders creates a new Provider from a TracerProvider and a MeterProvider.
func CombineProviders(tracerProvider oteltrace.TracerProvider, meterProvider metric.MeterProvider) Provider {
	return provider{TracerProvider: tracerProvider, MeterProvider: meterProvider}
}

// NewNoopProvider creates a new Provider that records neither traces nor metrics.
func NewNoopProvider() Provider {
	return CombineProviders(tracenoop.NewTracerProvider(), metricnoop.NewMeterProvider())
}
