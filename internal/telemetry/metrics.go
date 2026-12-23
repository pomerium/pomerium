package telemetry

import (
	"sync"

	"go.opentelemetry.io/otel/metric"
)

// instruments lazily creates and caches the metric instruments of a component.
type instruments struct {
	meter  metric.Meter
	prefix string

	mu         sync.RWMutex
	counters   map[string]metric.Int64Counter
	histograms map[string]metric.Float64Histogram
	gauges     map[string]metric.Int64Gauge
}

func newInstruments(meter metric.Meter, component string) *instruments {
	return &instruments{
		meter:      meter,
		prefix:     component + ".",
		counters:   map[string]metric.Int64Counter{},
		histograms: map[string]metric.Float64Histogram{},
		gauges:     map[string]metric.Int64Gauge{},
	}
}

func (i *instruments) int64Gauge(name string) metric.Int64Gauge {
	return getOrCreate(&i.mu, i.gauges, name, func() metric.Int64Gauge {
		g, _ := i.meter.Int64Gauge(i.prefix + name)
		return g
	})
}

func (i *instruments) int64Counter(name string) metric.Int64Counter {
	return getOrCreate(&i.mu, i.counters, name, func() metric.Int64Counter {
		c, _ := i.meter.Int64Counter(i.prefix + name)
		return c
	})
}

func (i *instruments) float64Histogram(name string, options ...metric.Float64HistogramOption) metric.Float64Histogram {
	return getOrCreate(&i.mu, i.histograms, name, func() metric.Float64Histogram {
		h, _ := i.meter.Float64Histogram(i.prefix+name, options...)
		return h
	})
}

func getOrCreate[T any](mu *sync.RWMutex, m map[string]T, name string, create func() T) T {
	mu.RLock()
	v, ok := m[name]
	mu.RUnlock()
	if ok {
		return v
	}

	mu.Lock()
	defer mu.Unlock()

	v, ok = m[name]
	if !ok {
		v = create()
		m[name] = v
	}
	return v
}
