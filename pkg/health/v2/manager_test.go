package healthv2

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	mgr, err := NewManager(time.Millisecond, 50*time.Millisecond)
	require.NoError(t, err)
	return mgr
}

func TestManager(t *testing.T) {
	t.Parallel()

	t.Run("register", func(t *testing.T) {
		t.Parallel()
		m := newTestManager(t)
		m.RegisterEvaluator(&fakeEvaluator{
			service:     ServiceProxy,
			component:   "proxy",
			initialized: alwaysOK,
			ready:       alwaysOK,
			healthy:     alwaysOK,
		})
		m.RegisterEvaluator(&fakeEvaluator{
			service:     ServiceControlPlane,
			component:   "xds",
			initialized: alwaysOK,
			ready:       alwaysOK,
			healthy:     alwaysOK,
		})
		m.poll(t.Context())
		assert.Equal(t, Snapshot{Results: []EvalStatus{
			running(ServiceControlPlane, "xds"),
			running(ServiceProxy, "proxy"),
		}}, m.Snapshot())
	})

	// tests that enforces the state transition starting -> ready.
	t.Run("uninitialized", func(t *testing.T) {
		t.Parallel()
		m := newTestManager(t)
		loading := Condition{Info: Info{Reason: "loading", Details: map[string]string{"k": "v"}}}
		var initialized atomic.Pointer[Condition]
		initialized.Store(&loading)
		var readyCalls atomic.Int32
		m.RegisterEvaluator(&fakeEvaluator{
			service:     ServiceProxy,
			component:   "proxy",
			initialized: loadCond(&initialized),
			ready: func(context.Context) (bool, Info) {
				readyCalls.Add(1)
				return true, Info{}
			},
			healthy: alwaysOK,
		})

		m.poll(t.Context())
		snap := m.Snapshot()
		assert.Equal(t, []EvalStatus{
			{Service: ServiceProxy, Component: "proxy", Initialized: loading, Ready: loading, Healthy: condOK()},
		}, snap.Results)
		assert.Zero(t, readyCalls.Load(), "ready is not called before initialized")
		assert.False(t, snap.Initialized())
		assert.False(t, snap.Ready())
		assert.True(t, snap.Healthy())

		initialized.Store(new(condOK()))
		m.poll(t.Context())
		assert.Equal(t, []EvalStatus{running(ServiceProxy, "proxy")}, m.Snapshot().Results)
		assert.Equal(t, int32(1), readyCalls.Load())

		initialized.Store(&loading)
		m.poll(t.Context())
		assert.Equal(t, []EvalStatus{running(ServiceProxy, "proxy")}, m.Snapshot().Results)
		assert.Equal(t, int32(2), readyCalls.Load())
	})

	t.Run("sink", func(t *testing.T) {
		t.Parallel()
		m := newTestManager(t)
		s1, s2 := &recordingSink{}, &recordingSink{}
		m.RegisterSink(s1)
		m.RegisterSink(s2)
		assert.False(t, s1.isStarted())
		assert.False(t, s2.isStarted())

		go m.Run(t.Context())
		t.Cleanup(m.Stop)
		assert.Eventually(t, s1.isStarted, time.Second, time.Millisecond)
		assert.Eventually(t, s2.isStarted, time.Second, time.Millisecond)
	})

	t.Run("notify", func(t *testing.T) {
		t.Parallel()
		m := newTestManager(t)
		var ready, healthy atomic.Pointer[Condition]
		ready.Store(new(condOK()))
		healthy.Store(new(condOK()))
		m.RegisterEvaluator(&fakeEvaluator{
			service:     ServiceProxy,
			component:   "proxy",
			initialized: alwaysOK,
			ready:       loadCond(&ready),
			healthy:     loadCond(&healthy),
		})
		sink := &recordingSink{}
		m.RegisterSink(sink)

		m.poll(t.Context())
		assert.Equal(t, 1, sink.count(), "initial")

		m.poll(t.Context())
		assert.Equal(t, 1, sink.count(), "unchanged")

		healthy.Store(new(condFail("unhealthy")))
		m.poll(t.Context())
		assert.Equal(t, 2, sink.count(), "reason_change")

		ready.Store(new(condOK("role", "follower")))
		healthy.Store(new(condFail("healthy")))
		m.poll(t.Context())
		assert.Equal(t, 3, sink.count(), "details_change")

		m.poll(t.Context())
		assert.Equal(t, 3, sink.count(), "details_unchanged")
	})
}

func TestManagerCheckTimeout(t *testing.T) {
	t.Parallel()

	m := newTestManager(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	var slowCalls atomic.Int32
	m.RegisterEvaluator(&fakeEvaluator{
		service:     ServiceDataBroker,
		component:   "slow",
		initialized: alwaysOK,
		ready: func(context.Context) (bool, Info) {
			slowCalls.Add(1)
			<-release
			return true, Info{}
		},
		healthy: alwaysOK,
	})
	m.RegisterEvaluator(&fakeEvaluator{
		service:     ServiceProxy,
		component:   "fast",
		initialized: alwaysOK,
		ready:       alwaysOK,
		healthy:     alwaysOK,
	})

	timedOut := condFail("health check DataBroker/slow timed out")
	for i := range 3 {
		start := time.Now()
		m.poll(t.Context())
		assert.Less(t, time.Since(start), time.Second, "poll %d is bounded by the check timeout", i)

		snap := m.Snapshot()
		assert.Equal(t, []EvalStatus{
			{Service: ServiceDataBroker, Component: "slow", Initialized: timedOut, Ready: timedOut, Healthy: timedOut},
			running(ServiceProxy, "fast"),
		}, snap.Results)
		assert.False(t, snap.Ready())
		assert.False(t, snap.Healthy())
	}
	assert.Equal(t, int32(1), slowCalls.Load(), "no second call while the first is in flight")
}

// makes sure we aren't opening duplicate polls or scheduling them immediately
// after the last one finished.
func TestManagerPollIntervalAfterTimeout(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const (
			pollInterval = time.Second
			evalTimeout  = 5 * time.Second
		)
		m, err := NewManager(pollInterval, evalTimeout)
		require.NoError(t, err)

		release := make(chan struct{})
		m.RegisterEvaluator(&fakeEvaluator{
			service:     ServiceDataBroker,
			component:   "slow",
			initialized: alwaysOK,
			ready: func(context.Context) (bool, Info) {
				<-release
				return true, Info{}
			},
			healthy: alwaysOK,
		})

		starts := make(chan time.Time, 16)
		m.RegisterEvaluator(&fakeEvaluator{
			service:     ServiceProxy,
			component:   "fast",
			initialized: alwaysOK,
			ready: func(context.Context) (bool, Info) {
				starts <- time.Now()
				return true, Info{}
			},
			healthy: alwaysOK,
		})

		start := time.Now()
		go m.Run(t.Context())

		for i, want := range []time.Time{
			start,
			start.Add(evalTimeout + pollInterval),
			start.Add(evalTimeout + 2*pollInterval),
		} {
			assert.Equal(t, want, <-starts, "poll %d", i)
		}

		m.Stop()
		close(release)
	})
}
