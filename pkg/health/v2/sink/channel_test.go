package sink

import (
	"testing"

	"github.com/stretchr/testify/assert"

	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

func TestChannel(t *testing.T) {
	t.Parallel()

	signaled := func(c <-chan struct{}) bool {
		select {
		case <-c:
			return true
		default:
			return false
		}
	}

	a := healthv2.EvalStatus{
		Service:     healthv2.ServiceProxy,
		Component:   "a",
		Initialized: condOK(),
		Ready:       condOK(),
		Healthy:     condOK(),
	}

	t.Run("empty", func(t *testing.T) {
		sink := NewChannel()
		sink.Notify(healthv2.Snapshot{})
		assert.False(t, signaled(sink.OnInitialized()))
	})

	t.Run("starting", func(t *testing.T) {
		sink := NewChannel()
		sink.Notify(healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
			Service:     healthv2.ServiceProxy,
			Component:   "b",
			Initialized: condFail("loading"),
			Ready:       condOK(),
			Healthy:     condOK(),
		}}})
		assert.False(t, signaled(sink.OnInitialized()))
	})

	t.Run("not yet ready", func(t *testing.T) {
		sink := NewChannel()
		sink.Notify(healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
			Service:     healthv2.ServiceProxy,
			Component:   "b",
			Initialized: condOK(),
			Ready:       condFail("syncing"),
			Healthy:     condOK(),
		}}})
		assert.True(t, signaled(sink.OnInitialized()))
	})

	t.Run("ready but not initialized", func(t *testing.T) {
		sink := NewChannel()
		sink.Notify(healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
			Service:     healthv2.ServiceProxy,
			Component:   "b",
			Initialized: condFail("initializing"),
			Ready:       condOK(),
			Healthy:     condOK(),
		}}})
		assert.False(t, signaled(sink.OnInitialized()))
		sink.Notify(healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
			Service:     healthv2.ServiceProxy,
			Component:   "b",
			Initialized: condOK(),
			Ready:       condOK(),
			Healthy:     condOK(),
		}}})
		assert.True(t, signaled(sink.OnInitialized()))
	})

	t.Run("send once", func(t *testing.T) {
		sink := NewChannel()
		snap := healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
			Service:     healthv2.ServiceProxy,
			Component:   "b",
			Initialized: condOK(),
			Ready:       condOK(),
			Healthy:     condOK(),
		}}}
		sink.Notify(snap)
		assert.True(t, signaled(sink.OnInitialized()))
		sink.Notify(snap)
		assert.False(t, signaled(sink.OnInitialized()))
	})
}
