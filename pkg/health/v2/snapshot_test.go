package healthv2

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSnapshotProbes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		results     []EvalStatus
		initialized bool
		ready       bool
		healthy     bool
	}{
		{
			name: "empty",
		},
		{
			name:        "ok",
			results:     []EvalStatus{healthy(ServiceProxy, "foo")},
			initialized: true,
			ready:       true,
			healthy:     true,
		},
		{
			name:    "starting",
			results: []EvalStatus{starting(ServiceProxy, "foo")},
			healthy: true,
		},
		{
			name:        "not ready",
			results:     []EvalStatus{notReady(ServiceProxy, "foo")},
			initialized: true,
			healthy:     true,
		},
		{
			name:        "unhealthy",
			results:     []EvalStatus{unhealthy(ServiceProxy, "foo")},
			initialized: true,
			ready:       true,
		},
		{
			name: "unhealthy one",
			results: []EvalStatus{
				notReady(ServiceProxy, "foo"),
				unhealthy(ServiceProxy, "bar"),
			},
			initialized: true,
		},
	} {
		snap := Snapshot{Results: tc.results}
		assert.Equal(t, tc.initialized, snap.Initialized(), "%s: initialized", tc.name)
		assert.Equal(t, tc.ready, snap.Ready(), "%s: ready", tc.name)
		assert.Equal(t, tc.healthy, snap.Healthy(), "%s: healthy", tc.name)
	}
}

func TestSnapshotKeys(t *testing.T) {
	t.Parallel()

	assert.Empty(t, Snapshot{}.Keys())
	assert.Equal(t, []string{"Authorize/bar", "Proxy/foo"}, Snapshot{Results: []EvalStatus{
		healthy(ServiceProxy, "foo"),
		healthy(ServiceAuthorize, "bar"),
	}}.Keys())
}

func TestEvalStatusState(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status EvalStatus
		state  State
	}{
		{
			name:   "ok",
			status: healthy(ServiceProxy, "foo"),
			state:  StateOK,
		},
		{
			name:   "starting",
			status: starting(ServiceProxy, "foo"),
			state:  StateStarting,
		},
		{
			name:   "not ready",
			status: notReady(ServiceProxy, "foo"),
			state:  StateNotReady,
		},
		{
			name:   "unhealthy",
			status: unhealthy(ServiceProxy, "foo"),
			state:  StateUnhealthy,
		},
		{
			name: "starting > unhealthy",
			status: EvalStatus{
				Service:     ServiceProxy,
				Component:   "foo",
				Initialized: condFail("loading"),
				Ready:       condFail("loading"),
				Healthy:     condFail("unhealthy"),
			},
			state: StateStarting,
		},
		{
			name: "unhealthy > not ready",
			status: EvalStatus{
				Service:     ServiceProxy,
				Component:   "foo",
				Initialized: condOK(),
				Ready:       condFail("syncing"),
				Healthy:     condFail("unhealthy"),
			},
			state: StateUnhealthy,
		},
	} {
		assert.Equal(t, tc.state, tc.status.State(), tc.name)
	}
}
