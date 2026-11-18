package healthv2

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSnapshotProbes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name                        string
		results                     []EvalStatus
		initialized, ready, healthy bool
		keys                        []string
	}{
		{
			name: "empty",
		},
		{
			name:        "ok",
			results:     []EvalStatus{running(ServiceProxy, "c")},
			initialized: true, ready: true, healthy: true,
			keys: []string{"Proxy/c"},
		},
		{
			name:    "starting",
			results: []EvalStatus{uninitialized(running("", "c"), "loading")},
			healthy: true,
			keys:    []string{"/c"},
		},
		{
			name:        "not_ready",
			results:     []EvalStatus{evalResult("", "c", condOK(), condFail("syncing"), condOK())},
			initialized: true, healthy: true,
			keys: []string{"/c"},
		},
		{
			name:        "unhealthy",
			results:     []EvalStatus{evalResult("", "c", condOK(), condOK(), condFail("unhealthy"))},
			initialized: true, ready: true,
			keys: []string{"/c"},
		},
		{
			name:    "uninitialized_ready",
			results: []EvalStatus{evalResult("", "c", condFail("loading"), condOK(), condOK())},
			ready:   true, healthy: true,
			keys: []string{"/c"},
		},
		{
			name: "one_of_many",
			results: []EvalStatus{
				running(ServiceAuthorize, "b"),
				evalResult(ServiceAuthorize, "c", condOK(), condFail("syncing"), condFail("unhealthy")),
				running(ServiceProxy, "a"),
			},
			initialized: true,
			keys:        []string{"Authorize/b", "Authorize/c", "Proxy/a"},
		},
		{
			name: "info_ignored",
			results: []EvalStatus{evalResult("", "c", condOK(),
				Condition{OK: true, Info: Info{Reason: "stale", Details: map[string]string{"role": "follower"}}},
				condOK("k", "v"),
			)},
			initialized: true, ready: true, healthy: true,
			keys: []string{"/c"},
		},
	} {
		snap := Snapshot{Results: tc.results}
		assert.Equal(t, tc.initialized, snap.Initialized(), "initialized")
		assert.Equal(t, tc.ready, snap.Ready(), "ready")
		assert.Equal(t, tc.healthy, snap.Healthy(), "healthy")
		assert.Equal(t, tc.keys, snap.Keys(), "keys")
	}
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
			status: uninitialized(running("", "c"), "loading"),
			state:  StateStarting,
		},
		{
			name:   "not_ready",
			status: evalResult("", "c", condOK(), condFail("syncing"), condOK()),
			state:  StateNotReady,
		},
		{
			name:   "unhealthy",
			status: evalResult("", "c", condOK(), condOK(), condFail("unhealthy")),
			state:  StateUnhealthy,
		},
		{
			name:   "starting_over_unhealthy",
			status: uninitialized(evalResult("", "c", condOK(), condOK(), condFail("unhealthy")), "loading"),
			state:  StateStarting,
		},
		{
			name:   "starting_over_ready",
			status: evalResult("", "c", condFail("loading"), condOK(), condOK()),
			state:  StateStarting,
		},
		{
			name:   "unhealthy_over_not_ready",
			status: evalResult("", "c", condOK(), condFail("syncing"), condFail("unhealthy")),
			state:  StateUnhealthy,
		},
	} {
		assert.Equal(t, tc.state, tc.status.State())
	}
}
