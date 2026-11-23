package sink

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

func condOK(details ...string) healthv2.Condition {
	if len(details)%2 != 0 {
		panic("requires k1,v1,k2,v2 format")
	}
	if len(details) == 0 {
		return healthv2.Condition{OK: true}
	}
	m := make(map[string]string, len(details)/2)
	for i := 0; i < len(details); i += 2 {
		m[details[i]] = details[i+1]
	}
	return healthv2.Condition{OK: true, Info: healthv2.Info{Details: m}}
}

func condFail(reason string) healthv2.Condition {
	return healthv2.Condition{Info: healthv2.Info{Reason: reason}}
}

func checkerStatus(name string, ready, healthy healthv2.Condition) healthv2.EvalStatus {
	return healthv2.EvalStatus{Service: healthv2.ServiceProxy, Component: name, Initialized: condOK(), Ready: ready, Healthy: healthy}
}

func uninitialized(c healthv2.EvalStatus, reason string) healthv2.EvalStatus {
	c.Initialized = condFail(reason)
	return c
}

func running(name string) healthv2.EvalStatus {
	return checkerStatus(name, condOK(), condOK())
}

func snapshotOf(checkers ...healthv2.EvalStatus) healthv2.Snapshot {
	return healthv2.Snapshot{Results: checkers}
}

type testEvaluator struct {
	name    string
	ready   atomic.Pointer[healthv2.Condition]
	healthy atomic.Pointer[healthv2.Condition]
}

func newSimpleEvaluator(name string) *testEvaluator {
	c := &testEvaluator{name: name}
	c.set(condOK(), condOK())
	return c
}

func (c *testEvaluator) set(ready, healthy healthv2.Condition) {
	c.ready.Store(&ready)
	c.healthy.Store(&healthy)
}

func (c *testEvaluator) Service() healthv2.ServiceID { return healthv2.ServiceProxy }

func (c *testEvaluator) Component() string { return c.name }

func (c *testEvaluator) Initialized(context.Context) (bool, healthv2.Info) {
	return true, healthv2.Info{}
}

func (c *testEvaluator) Ready(context.Context) (bool, healthv2.Info) {
	r := c.ready.Load()
	return r.OK, r.Info
}

func (c *testEvaluator) Healthy(context.Context) (bool, healthv2.Info) {
	h := c.healthy.Load()
	return h.OK, h.Info
}

func (c *testEvaluator) OnShutdown(context.Context, error) {}

func readGolden(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return data
}

func runManager(t *testing.T, m *healthv2.Manager) {
	t.Helper()
	go m.Run(t.Context())
}
