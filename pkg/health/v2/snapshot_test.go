package healthv2

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func starting(service ServiceID, component string) EvalStatus {
	return EvalStatus{
		Service:     service,
		Component:   component,
		Initialized: condFail("loading"),
		Ready:       condFail("loading"),
		Healthy:     condOK(),
	}
}

func notReady(service ServiceID, component string) EvalStatus {
	return EvalStatus{
		Service:     service,
		Component:   component,
		Initialized: condOK(),
		Ready:       condFail("syncing"),
		Healthy:     condOK(),
	}
}

func unhealthy(service ServiceID, component string) EvalStatus {
	return EvalStatus{
		Service:     service,
		Component:   component,
		Initialized: condOK(),
		Ready:       condOK(),
		Healthy:     condFail("unhealthy"),
	}
}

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
			results:     []EvalStatus{running(ServiceProxy, "c")},
			initialized: true,
			ready:       true,
			healthy:     true,
		},
		{
			name:    "starting",
			results: []EvalStatus{starting("", "c")},
			healthy: true,
		},
		{
			name:        "not_ready",
			results:     []EvalStatus{notReady("", "c")},
			initialized: true,
			healthy:     true,
		},
		{
			name:        "unhealthy",
			results:     []EvalStatus{unhealthy("", "c")},
			initialized: true,
			ready:       true,
		},
		{
			name: "one_of_many",
			results: []EvalStatus{
				running(ServiceProxy, "a"),
				notReady(ServiceAuthorize, "b"),
				unhealthy(ServiceAuthorize, "c"),
			},
			initialized: true,
		},
		{
			name: "info_ignored",
			results: []EvalStatus{{
				Component:   "c",
				Initialized: condOK(),
				Ready:       Condition{OK: true, Info: Info{Reason: "stale", Details: map[string]string{"role": "follower"}}},
				Healthy:     condOK("k", "v"),
			}},
			initialized: true,
			ready:       true,
			healthy:     true,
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
	assert.Equal(t, []string{"Authorize/b", "Proxy/a"}, Snapshot{Results: []EvalStatus{
		running(ServiceProxy, "a"),
		running(ServiceAuthorize, "b"),
	}}.Keys())
}

func TestCheckerStatusState(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status EvalStatus
		state  State
	}{
		{
			name:   "ok",
			status: running("", "c"),
			state:  StateOK,
		},
		{
			name:   "starting",
			status: starting("", "c"),
			state:  StateStarting,
		},
		{
			name:   "not_ready",
			status: notReady("", "c"),
			state:  StateNotReady,
		},
		{
			name:   "unhealthy",
			status: unhealthy("", "c"),
			state:  StateUnhealthy,
		},
		{
			name: "starting > unhealthy",
			status: EvalStatus{
				Component:   "c",
				Initialized: condFail("loading"),
				Ready:       condFail("loading"),
				Healthy:     condFail("unhealthy"),
			},
			state: StateStarting,
		},
		{
			status: EvalStatus{
				Component:   "c",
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
