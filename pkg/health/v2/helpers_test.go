package healthv2

import (
	"context"
	"sync"
	"sync/atomic"
)

func condOK(details ...string) Condition {
	if len(details)%2 != 0 {
		panic("requires k1,v1,k2,v2 format")
	}
	if len(details) == 0 {
		return Condition{OK: true}
	}
	m := make(map[string]string, len(details)/2)
	for i := 0; i < len(details); i += 2 {
		m[details[i]] = details[i+1]
	}
	return Condition{OK: true, Info: Info{Details: m}}
}

func condFail(reason string) Condition {
	return Condition{Info: Info{Reason: reason}}
}

func healthy(service ServiceID, component string) EvalStatus {
	return EvalStatus{
		Service:     service,
		Component:   component,
		Initialized: condOK(),
		Ready:       condOK(),
		Healthy:     condOK(),
	}
}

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

type fakeEvaluator struct {
	ServiceEvaluator
	service     ServiceID
	component   string
	initialized func(context.Context) (bool, Info)
	ready       func(context.Context) (bool, Info)
	healthy     func(context.Context) (bool, Info)
}

func (f *fakeEvaluator) Service() ServiceID { return f.service }

func (f *fakeEvaluator) Component() string { return f.component }

func (f *fakeEvaluator) Initialized(ctx context.Context) (bool, Info) { return f.initialized(ctx) }

func (f *fakeEvaluator) Ready(ctx context.Context) (bool, Info) { return f.ready(ctx) }

func (f *fakeEvaluator) Healthy(ctx context.Context) (bool, Info) { return f.healthy(ctx) }

func alwaysOK(context.Context) (bool, Info) { return true, Info{} }

func loadCond(p *atomic.Pointer[Condition]) func(context.Context) (bool, Info) {
	return func(context.Context) (bool, Info) {
		c := p.Load()
		return c.OK, c.Info
	}
}

type recordingSink struct {
	mu      sync.Mutex
	snaps   []Snapshot
	started bool
}

func (s *recordingSink) Run() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started = true
}

func (s *recordingSink) isStarted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

func (s *recordingSink) Notify(snap Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snaps = append(s.snaps, snap)
}

func (s *recordingSink) Shutdown(context.Context) {}

func (s *recordingSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.snaps)
}
