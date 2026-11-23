package sink

import (
	"context"
	"sync"

	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

// Channel is used for control flow, where you need
// to run something only after pomerium is initialized. You need
// to register them individually if you want to use
// them in multiple places.
// Currently used only for tests.
type Channel struct {
	mu       sync.Mutex
	sentInit bool

	onInit chan struct{}
}

var _ healthv2.HealthSink = (*Channel)(nil)

func NewChannel() *Channel {
	return &Channel{onInit: make(chan struct{}, 1)}
}

// OnInitialized is signaled at most once.
func (c *Channel) OnInitialized() <-chan struct{} { return c.onInit }

func (c *Channel) Run() {}

func (c *Channel) Shutdown(context.Context) {}

func (c *Channel) Notify(snap healthv2.Snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.sentInit && snap.Initialized() {
		c.sentInit = true
		c.onInit <- struct{}{}
	}
}
