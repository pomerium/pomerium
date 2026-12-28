package healthv2

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pomerium/pomerium/internal/log"
)

const (
	DefaultPollInterval = time.Second
	DefaultEvalTimeout  = time.Second * 30
)

type checkerKey struct {
	service ServiceID
	name    string
}

type evalState struct {
	ServiceEvaluator
	pending     chan EvalStatus
	initialized Condition
}

type Manager struct {
	pollInterval time.Duration
	evalTimeout  time.Duration

	evaluators map[checkerKey]*evalState

	sinks []HealthSink

	snapshot   atomic.Pointer[Snapshot]
	lastPolled atomic.Pointer[time.Time]

	done     chan struct{}
	stopOnce sync.Once
}

func NewManager(
	pollInterval time.Duration,
	evalTimeout time.Duration,
) (*Manager, error) {
	if pollInterval <= 0 {
		return nil, fmt.Errorf("invalid poll interval : %d", pollInterval)
	}
	if evalTimeout <= 0 {
		return nil, fmt.Errorf("invalid eval timeout : %d", evalTimeout)
	}

	m := &Manager{
		pollInterval: pollInterval,
		evalTimeout:  evalTimeout,

		evaluators: map[checkerKey]*evalState{},
		done:       make(chan struct{}),
	}
	m.snapshot.Store(&Snapshot{})
	return m, nil
}

// RegisterEvaluator registers the set of evaluators the Manager polls and aggregates the status from.
//
// !! MUST be called before Run.
func (m *Manager) RegisterEvaluator(evaluators ...ServiceEvaluator) {
	if len(evaluators) == 0 {
		panic("bug: incorrect usage of register health checker")
	}

	uniq := map[checkerKey]struct{}{}
	for _, e := range evaluators {
		k := checkerKey{e.Service(), e.Component()}
		if _, ok := uniq[k]; ok {
			panic(fmt.Sprintf("bug: incorrect usage, duplicate evaluator : %s", uniq))
		}
		uniq[k] = struct{}{}
		m.evaluators[checkerKey{e.Service(), e.Component()}] = &evalState{ServiceEvaluator: e}
	}
}

// LastPoll helps some Sink implementations detect stalls/ send appropriate hearbeats.
func (m *Manager) LastPoll() time.Time {
	return *m.lastPolled.Load()
}

// RegisterSink registers an integration like HTTP probes, systemd, metrics, etc.
// as destinations of the health evaluators registered by this manager.
//
// !! MUST be called before Run.
func (m *Manager) RegisterSink(s HealthSink) {
	m.sinks = append(m.sinks, s)
}

func (m *Manager) Snapshot() Snapshot {
	return *m.snapshot.Load()
}

// Run polls until Stop is called. Canceling ctx does not stop polling.
func (m *Manager) Run(ctx context.Context) {
	for _, s := range m.sinks {
		s.Run()
	}
	ctx = context.WithoutCancel(ctx)
	t := time.NewTimer(m.pollInterval)
	defer t.Stop()
	for {
		m.poll(ctx)
		t.Reset(m.pollInterval)
		select {
		case <-t.C:
		case <-m.done:
			return
		}
	}
}

func (m *Manager) poll(ctx context.Context) {
	states := slices.Collect(maps.Values(m.evaluators))
	statuses := make([]EvalStatus, len(states))
	var wg sync.WaitGroup
	for i, st := range states {
		wg.Go(func() { statuses[i] = m.checkWithTimeout(ctx, st) })
	}
	wg.Wait()
	m.lastPolled.Store(new(time.Now()))
	slices.SortFunc(statuses, func(a, b EvalStatus) int {
		return cmp.Or(cmp.Compare(a.Service, b.Service), cmp.Compare(a.Component, b.Component))
	})
	m.publish(Snapshot{Results: statuses})
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() { close(m.done) })
}

// checkWithTimeout reports a check as failed if it exceeds evalTimeout or is
// still running from a previous poll. A running check is not started again.
func (m *Manager) checkWithTimeout(ctx context.Context, st *evalState) EvalStatus {
	if st.pending != nil {
		select {
		case <-st.pending:
		default:
			return st.timedOut()
		}
	}
	checkCtx, cancel := context.WithTimeout(ctx, m.evalTimeout)
	defer cancel()

	done := make(chan EvalStatus, 1)
	st.pending = done
	go func() { done <- st.check(checkCtx) }()

	select {
	case status := <-done:
		st.pending = nil
		return status
	case <-checkCtx.Done():
		log.Ctx(ctx).Warn().
			Str("service-id", string(st.Service())).
			Str("component", st.Component()).
			Msg("health check timed out")
		return st.timedOut()
	}
}

func (st *evalState) check(ctx context.Context) EvalStatus {
	if !st.initialized.OK {
		st.initialized = toCond(st.Initialized(ctx))
	}
	ready := st.initialized
	// only check ready once we have started up successfully.
	if st.initialized.OK {
		ready = toCond(st.Ready(ctx))
	}
	return EvalStatus{
		Service:     st.Service(),
		Component:   st.Component(),
		Initialized: st.initialized,
		Ready:       ready,
		Healthy:     toCond(st.Healthy(ctx)),
	}
}

func toCond(ok bool, info Info) Condition {
	info.Details = maps.Clone(info.Details)
	return Condition{OK: ok, Info: info}
}

func (st *evalState) timedOut() EvalStatus {
	failed := Condition{Info: Info{
		Reason: fmt.Sprintf("health check %s/%s timed out", st.Service(), st.Component()),
	}}
	return EvalStatus{Service: st.Service(), Component: st.Component(), Initialized: failed, Ready: failed, Healthy: failed}
}

func (m *Manager) publish(snap Snapshot) {
	if prev := m.snapshot.Swap(&snap); prev.Equal(snap) {
		return
	}
	for _, s := range m.sinks {
		s.Notify(snap)
	}
}
