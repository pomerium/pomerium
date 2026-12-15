package sink

import (
	"sync/atomic"
	"time"

	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

type ProgressPoller interface {
	LastPoll() time.Time
}

// pendingSnapshot is used to store the latest snapshot seen
// and used to signal a non-blocking wake-up in health Sink implementations
// for processing
type pendingSnapshot struct {
	snap   atomic.Pointer[healthv2.Snapshot]
	signal chan struct{}
}

func newPendingSnapshot() *pendingSnapshot {
	l := &pendingSnapshot{signal: make(chan struct{}, 1)}
	l.snap.Store(&healthv2.Snapshot{})
	return l
}

// store never blocks.
func (l *pendingSnapshot) store(s healthv2.Snapshot) {
	l.snap.Store(&s)
	l.resignal()
}

// resignal never blocks.
func (l *pendingSnapshot) resignal() {
	select {
	case l.signal <- struct{}{}:
	default:
	}
}

func (l *pendingSnapshot) load() healthv2.Snapshot {
	return *l.snap.Load()
}
