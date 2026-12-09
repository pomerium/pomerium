package isc

import (
	"context"
	"net"
)

// Dial establishes a connection to another service.
func (mgr *Manager) Dial(ctx context.Context, service, addr string) (net.Conn, error) {
}

// Listen starts a listener for a service.
func (mgr *Manager) Listen(ctx context.Context, service, addr string) (net.Listener, error) {
}
