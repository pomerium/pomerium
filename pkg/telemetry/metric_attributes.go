package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// WithMetricAttributes returns a Provider that adds attributes to every metric
// measurement recorded with it. Traces are not affected.
//
// getAttributes is called for each measurement, so the attributes can change
// over time. It must be safe for concurrent use. If a measurement sets the same
// attribute, the measurement's value is used.
func WithMetricAttributes(provider Provider, getAttributes func() attribute.Set) Provider {
	return CombineProviders(provider, attributesMeterProvider{provider, getAttributes})
}

type attributesMeterProvider struct {
	metric.MeterProvider
	getAttributes attributesFunc
}

func (p attributesMeterProvider) Meter(name string, options ...metric.MeterOption) metric.Meter {
	return attributesMeter{p.MeterProvider.Meter(name, options...), p.getAttributes}
}

type attributesFunc func() attribute.Set

// prependAttributes adds the attributes before the other options because later
// options take precedence.
func prependAttributes[T any](getAttributes attributesFunc, options []T) []T {
	attrs := getAttributes()
	if attrs.Len() == 0 {
		return options
	}
	// a MeasurementOption is an AddOption, a RecordOption and an ObserveOption
	option := any(metric.WithAttributeSet(attrs)).(T)
	return append([]T{option}, options...)
}

type attributesMeter struct {
	metric.Meter
	getAttributes attributesFunc
}

func (m attributesMeter) RegisterCallback(f metric.Callback, instruments ...metric.Observable) (metric.Registration, error) {
	return m.Meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		return f(ctx, attributesObserver{o, m.getAttributes})
	}, instruments...)
}

type attributesObserver struct {
	metric.Observer
	getAttributes attributesFunc
}

func (o attributesObserver) ObserveFloat64(instrument metric.Float64Observable, value float64, options ...metric.ObserveOption) {
	o.Observer.ObserveFloat64(instrument, value, prependAttributes(o.getAttributes, options)...)
}

func (o attributesObserver) ObserveInt64(instrument metric.Int64Observable, value int64, options ...metric.ObserveOption) {
	o.Observer.ObserveInt64(instrument, value, prependAttributes(o.getAttributes, options)...)
}

func (m attributesMeter) Int64Counter(name string, options ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	i, err := m.Meter.Int64Counter(name, options...)
	return attributesInt64Counter{i, m.getAttributes}, err
}

type attributesInt64Counter struct {
	metric.Int64Counter
	getAttributes attributesFunc
}

func (i attributesInt64Counter) Add(ctx context.Context, value int64, options ...metric.AddOption) {
	i.Int64Counter.Add(ctx, value, prependAttributes(i.getAttributes, options)...)
}

func (m attributesMeter) Int64UpDownCounter(name string, options ...metric.Int64UpDownCounterOption) (metric.Int64UpDownCounter, error) {
	i, err := m.Meter.Int64UpDownCounter(name, options...)
	return attributesInt64UpDownCounter{i, m.getAttributes}, err
}

type attributesInt64UpDownCounter struct {
	metric.Int64UpDownCounter
	getAttributes attributesFunc
}

func (i attributesInt64UpDownCounter) Add(ctx context.Context, value int64, options ...metric.AddOption) {
	i.Int64UpDownCounter.Add(ctx, value, prependAttributes(i.getAttributes, options)...)
}

func (m attributesMeter) Int64Histogram(name string, options ...metric.Int64HistogramOption) (metric.Int64Histogram, error) {
	i, err := m.Meter.Int64Histogram(name, options...)
	return attributesInt64Histogram{i, m.getAttributes}, err
}

type attributesInt64Histogram struct {
	metric.Int64Histogram
	getAttributes attributesFunc
}

func (i attributesInt64Histogram) Record(ctx context.Context, value int64, options ...metric.RecordOption) {
	i.Int64Histogram.Record(ctx, value, prependAttributes(i.getAttributes, options)...)
}

func (m attributesMeter) Int64Gauge(name string, options ...metric.Int64GaugeOption) (metric.Int64Gauge, error) {
	i, err := m.Meter.Int64Gauge(name, options...)
	return attributesInt64Gauge{i, m.getAttributes}, err
}

type attributesInt64Gauge struct {
	metric.Int64Gauge
	getAttributes attributesFunc
}

func (i attributesInt64Gauge) Record(ctx context.Context, value int64, options ...metric.RecordOption) {
	i.Int64Gauge.Record(ctx, value, prependAttributes(i.getAttributes, options)...)
}

func (m attributesMeter) Int64ObservableCounter(name string, options ...metric.Int64ObservableCounterOption) (metric.Int64ObservableCounter, error) {
	cfg := metric.NewInt64ObservableCounterConfig(options...)
	options = []metric.Int64ObservableCounterOption{metric.WithDescription(cfg.Description()), metric.WithUnit(cfg.Unit())}
	for _, callback := range cfg.Callbacks() {
		options = append(options, m.withInt64Callback(callback))
	}
	return m.Meter.Int64ObservableCounter(name, options...)
}

func (m attributesMeter) Int64ObservableUpDownCounter(name string, options ...metric.Int64ObservableUpDownCounterOption) (metric.Int64ObservableUpDownCounter, error) {
	cfg := metric.NewInt64ObservableUpDownCounterConfig(options...)
	options = []metric.Int64ObservableUpDownCounterOption{metric.WithDescription(cfg.Description()), metric.WithUnit(cfg.Unit())}
	for _, callback := range cfg.Callbacks() {
		options = append(options, m.withInt64Callback(callback))
	}
	return m.Meter.Int64ObservableUpDownCounter(name, options...)
}

func (m attributesMeter) Int64ObservableGauge(name string, options ...metric.Int64ObservableGaugeOption) (metric.Int64ObservableGauge, error) {
	cfg := metric.NewInt64ObservableGaugeConfig(options...)
	options = []metric.Int64ObservableGaugeOption{metric.WithDescription(cfg.Description()), metric.WithUnit(cfg.Unit())}
	for _, callback := range cfg.Callbacks() {
		options = append(options, m.withInt64Callback(callback))
	}
	return m.Meter.Int64ObservableGauge(name, options...)
}

func (m attributesMeter) withInt64Callback(callback metric.Int64Callback) metric.Int64ObservableOption {
	return metric.WithInt64Callback(func(ctx context.Context, o metric.Int64Observer) error {
		return callback(ctx, attributesInt64Observer{o, m.getAttributes})
	})
}

type attributesInt64Observer struct {
	metric.Int64Observer
	getAttributes attributesFunc
}

func (o attributesInt64Observer) Observe(value int64, options ...metric.ObserveOption) {
	o.Int64Observer.Observe(value, prependAttributes(o.getAttributes, options)...)
}

func (m attributesMeter) Float64Counter(name string, options ...metric.Float64CounterOption) (metric.Float64Counter, error) {
	i, err := m.Meter.Float64Counter(name, options...)
	return attributesFloat64Counter{i, m.getAttributes}, err
}

type attributesFloat64Counter struct {
	metric.Float64Counter
	getAttributes attributesFunc
}

func (i attributesFloat64Counter) Add(ctx context.Context, value float64, options ...metric.AddOption) {
	i.Float64Counter.Add(ctx, value, prependAttributes(i.getAttributes, options)...)
}

func (m attributesMeter) Float64UpDownCounter(name string, options ...metric.Float64UpDownCounterOption) (metric.Float64UpDownCounter, error) {
	i, err := m.Meter.Float64UpDownCounter(name, options...)
	return attributesFloat64UpDownCounter{i, m.getAttributes}, err
}

type attributesFloat64UpDownCounter struct {
	metric.Float64UpDownCounter
	getAttributes attributesFunc
}

func (i attributesFloat64UpDownCounter) Add(ctx context.Context, value float64, options ...metric.AddOption) {
	i.Float64UpDownCounter.Add(ctx, value, prependAttributes(i.getAttributes, options)...)
}

func (m attributesMeter) Float64Histogram(name string, options ...metric.Float64HistogramOption) (metric.Float64Histogram, error) {
	i, err := m.Meter.Float64Histogram(name, options...)
	return attributesFloat64Histogram{i, m.getAttributes}, err
}

type attributesFloat64Histogram struct {
	metric.Float64Histogram
	getAttributes attributesFunc
}

func (i attributesFloat64Histogram) Record(ctx context.Context, value float64, options ...metric.RecordOption) {
	i.Float64Histogram.Record(ctx, value, prependAttributes(i.getAttributes, options)...)
}

func (m attributesMeter) Float64Gauge(name string, options ...metric.Float64GaugeOption) (metric.Float64Gauge, error) {
	i, err := m.Meter.Float64Gauge(name, options...)
	return attributesFloat64Gauge{i, m.getAttributes}, err
}

type attributesFloat64Gauge struct {
	metric.Float64Gauge
	getAttributes attributesFunc
}

func (i attributesFloat64Gauge) Record(ctx context.Context, value float64, options ...metric.RecordOption) {
	i.Float64Gauge.Record(ctx, value, prependAttributes(i.getAttributes, options)...)
}

func (m attributesMeter) Float64ObservableCounter(name string, options ...metric.Float64ObservableCounterOption) (metric.Float64ObservableCounter, error) {
	cfg := metric.NewFloat64ObservableCounterConfig(options...)
	options = []metric.Float64ObservableCounterOption{metric.WithDescription(cfg.Description()), metric.WithUnit(cfg.Unit())}
	for _, callback := range cfg.Callbacks() {
		options = append(options, m.withFloat64Callback(callback))
	}
	return m.Meter.Float64ObservableCounter(name, options...)
}

func (m attributesMeter) Float64ObservableUpDownCounter(name string, options ...metric.Float64ObservableUpDownCounterOption) (metric.Float64ObservableUpDownCounter, error) {
	cfg := metric.NewFloat64ObservableUpDownCounterConfig(options...)
	options = []metric.Float64ObservableUpDownCounterOption{metric.WithDescription(cfg.Description()), metric.WithUnit(cfg.Unit())}
	for _, callback := range cfg.Callbacks() {
		options = append(options, m.withFloat64Callback(callback))
	}
	return m.Meter.Float64ObservableUpDownCounter(name, options...)
}

func (m attributesMeter) Float64ObservableGauge(name string, options ...metric.Float64ObservableGaugeOption) (metric.Float64ObservableGauge, error) {
	cfg := metric.NewFloat64ObservableGaugeConfig(options...)
	options = []metric.Float64ObservableGaugeOption{metric.WithDescription(cfg.Description()), metric.WithUnit(cfg.Unit())}
	for _, callback := range cfg.Callbacks() {
		options = append(options, m.withFloat64Callback(callback))
	}
	return m.Meter.Float64ObservableGauge(name, options...)
}

func (m attributesMeter) withFloat64Callback(callback metric.Float64Callback) metric.Float64ObservableOption {
	return metric.WithFloat64Callback(func(ctx context.Context, o metric.Float64Observer) error {
		return callback(ctx, attributesFloat64Observer{o, m.getAttributes})
	})
}

type attributesFloat64Observer struct {
	metric.Float64Observer
	getAttributes attributesFunc
}

func (o attributesFloat64Observer) Observe(value float64, options ...metric.ObserveOption) {
	o.Float64Observer.Observe(value, prependAttributes(o.getAttributes, options)...)
}
