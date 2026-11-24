package sink

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

type metricPoint struct {
	service   healthv2.ServiceID
	component string
	status    string
}

type collectedMetrics struct {
	counts  map[metricPoint]int64
	gauge   map[metricPoint]int64
	startup map[string]float64
}

func toPoint(set attribute.Set) metricPoint {
	get := func(key attribute.Key) string {
		v, _ := set.Value(key)
		return v.AsString()
	}
	return metricPoint{
		service:   healthv2.ServiceID(get("group")),
		component: get("component"),
		status:    get("status"),
	}
}

func collectMetrics(t *testing.T, reader *sdkmetric.ManualReader) collectedMetrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &rm))

	got := collectedMetrics{counts: map[metricPoint]int64{}, gauge: map[metricPoint]int64{}, startup: map[string]float64{}}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch data := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, dp := range data.DataPoints {
					got.counts[toPoint(dp.Attributes)] += dp.Value
				}
			case metricdata.Gauge[int64]:
				for _, dp := range data.DataPoints {
					got.gauge[toPoint(dp.Attributes)] = dp.Value
				}
			case metricdata.Gauge[float64]:
				for _, dp := range data.DataPoints {
					got.startup[toPoint(dp.Attributes).component] = dp.Value
				}
			}
		}
	}
	return got
}

func statusPointsFromCollectedMetrics(t *testing.T, got collectedMetrics) []metricPoint {
	t.Helper()
	ret := []metricPoint{}
	for mp, val := range got.gauge {
		if val > 1 {
			assert.Fail(t, "invalid status gauge value")
		}
		if val > 0 {
			ret = append(ret, mp)
		}
	}
	return ret
}

type statusCount struct {
	service   healthv2.ServiceID
	component string
	count     int64
}

func statusCountsFromCollectedMetrics(t *testing.T, got collectedMetrics) []statusCount {
	t.Helper()
	byComponent := map[statusCount]int64{}
	for mp, val := range got.counts {
		if val < 1 {
			assert.Fail(t, "invalid status count value")
		}
		byComponent[statusCount{service: mp.service, component: mp.component}] += val
	}
	ret := []statusCount{}
	for key, count := range byComponent {
		key.count = count
		ret = append(ret, key)
	}
	return ret
}

func TestMetrics(t *testing.T) {
	t.Parallel()

	newSink := func(t *testing.T) (*Metrics, *sdkmetric.ManualReader) {
		reader := sdkmetric.NewManualReader()
		sink, err := NewMetrics(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test"), time.Now())
		require.NoError(t, err)
		return sink, reader
	}

	healthy := func(service healthv2.ServiceID, component string) healthv2.EvalStatus {
		return healthv2.EvalStatus{
			Service:     service,
			Component:   component,
			Initialized: condOK(),
			Ready:       condOK(),
			Healthy:     condOK(),
		}
	}

	starting := func(service healthv2.ServiceID, component string) healthv2.EvalStatus {
		return healthv2.EvalStatus{
			Service:   service,
			Component: component,
			Initialized: healthv2.Condition{
				OK: false,
			},
			Ready:   condOK(),
			Healthy: condOK(),
		}
	}

	notReady := func(service healthv2.ServiceID, component string) healthv2.EvalStatus {
		return healthv2.EvalStatus{
			Service:     service,
			Component:   component,
			Initialized: condOK(),
			Ready: healthv2.Condition{
				OK: false,
			},
			Healthy: condOK(),
		}
	}

	unhealthy := func(service healthv2.ServiceID, component string) healthv2.EvalStatus {
		return healthv2.EvalStatus{
			Service:     service,
			Component:   component,
			Initialized: condOK(),
			Ready:       condOK(),
			Healthy:     condFail("foo"),
		}
	}

	t.Run("simple lifecycle", func(t *testing.T) {
		sink, reader := newSink(t)

		sink.Notify(snapshotOf(
			starting(healthv2.ServiceControlPlane, "foo"),
			starting(healthv2.ServiceControlPlane, "bar"),
			healthy(healthv2.ServiceControlPlane, "baz"),
		))

		got := collectMetrics(t, reader)
		assert.ElementsMatch(t, statusPointsFromCollectedMetrics(t, got), []metricPoint{
			{
				service:   healthv2.ServiceControlPlane,
				component: "foo",
				status:    "starting",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "bar",
				status:    "starting",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "baz",
				status:    "ok",
			},
		})

		sink.Notify(snapshotOf(
			healthy(healthv2.ServiceControlPlane, "foo"),
			healthy(healthv2.ServiceControlPlane, "bar"),
			healthy(healthv2.ServiceControlPlane, "baz"),
		))

		got = collectMetrics(t, reader)
		assert.ElementsMatch(t, statusPointsFromCollectedMetrics(t, got), []metricPoint{
			{
				service:   healthv2.ServiceControlPlane,
				component: "foo",
				status:    "ok",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "bar",
				status:    "ok",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "baz",
				status:    "ok",
			},
		})

		sink.Notify(snapshotOf(
			notReady(healthv2.ServiceControlPlane, "foo"),
			healthy(healthv2.ServiceControlPlane, "bar"),
			healthy(healthv2.ServiceControlPlane, "baz"),
		))

		got = collectMetrics(t, reader)
		assert.ElementsMatch(t, statusPointsFromCollectedMetrics(t, got), []metricPoint{
			{
				service:   healthv2.ServiceControlPlane,
				component: "foo",
				status:    "not_ready",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "bar",
				status:    "ok",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "baz",
				status:    "ok",
			},
		})

		sink.Notify(snapshotOf(
			notReady(healthv2.ServiceControlPlane, "foo"),
			unhealthy(healthv2.ServiceControlPlane, "bar"),
			healthy(healthv2.ServiceControlPlane, "baz"),
		))

		got = collectMetrics(t, reader)
		assert.ElementsMatch(t, statusPointsFromCollectedMetrics(t, got), []metricPoint{
			{
				service:   healthv2.ServiceControlPlane,
				component: "foo",
				status:    "not_ready",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "bar",
				status:    "unhealthy",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "baz",
				status:    "ok",
			},
		})

		sink.Shutdown(t.Context())

		got = collectMetrics(t, reader)
		assert.ElementsMatch(t, statusPointsFromCollectedMetrics(t, got), []metricPoint{
			{
				service:   healthv2.ServiceControlPlane,
				component: "foo",
				status:    "terminating",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "bar",
				status:    "unhealthy",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "baz",
				status:    "terminating",
			},
		})

		sink.Notify(snapshotOf(
			healthy(healthv2.ServiceControlPlane, "foo"),
			healthy(healthv2.ServiceControlPlane, "bar"),
			healthy(healthv2.ServiceControlPlane, "baz"),
		))

		got = collectMetrics(t, reader)
		assert.ElementsMatch(t, statusPointsFromCollectedMetrics(t, got), []metricPoint{
			{
				service:   healthv2.ServiceControlPlane,
				component: "foo",
				status:    "terminating",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "bar",
				status:    "terminating",
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "baz",
				status:    "terminating",
			},
		})

		assert.ElementsMatch(t, statusCountsFromCollectedMetrics(t, got), []statusCount{
			{
				service:   healthv2.ServiceControlPlane,
				component: "foo",
				count:     4,
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "bar",
				count:     4,
			},
			{
				service:   healthv2.ServiceControlPlane,
				component: "baz",
				count:     2,
			},
		})
	})

	t.Run("startup", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			sink, reader := newSink(t)

			sink.Notify(snapshotOf(
				starting(healthv2.ServiceControlPlane, "foo"),
				healthy(healthv2.ServiceControlPlane, "bar"),
			))
			time.Sleep(5 * time.Second)

			sink.Notify(snapshotOf(
				healthy(healthv2.ServiceControlPlane, "foo"),
				healthy(healthv2.ServiceControlPlane, "bar"),
			))
			assert.Equal(t, map[string]float64{
				"foo": 5,
				"bar": 0,
			}, collectMetrics(t, reader).startup)
			time.Sleep(5 * time.Second)

			sink.Notify(snapshotOf(
				notReady(healthv2.ServiceControlPlane, "foo"),
				unhealthy(healthv2.ServiceControlPlane, "bar"),
			))
			sink.Notify(snapshotOf(
				healthy(healthv2.ServiceControlPlane, "foo"),
				healthy(healthv2.ServiceControlPlane, "bar"),
			))
			assert.Equal(t, map[string]float64{
				"foo": 5,
				"bar": 0,
			}, collectMetrics(t, reader).startup)

			sink.Shutdown(t.Context())

			assert.Equal(t, map[string]float64{
				"foo": 5,
				"bar": 0,
			}, collectMetrics(t, reader).startup)
		})
	})
}
