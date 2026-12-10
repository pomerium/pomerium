package isc

import (
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"net"
	"sync"
)

type generatedCertificate struct {
	certificate *x509.Certificate
	privateKey  *mldsa.PrivateKey
}

type Manager struct {
	cfg *config

	mu               sync.RWMutex
	certificateCache map[[2]string]*generatedCertificate
	connections      map[net.Conn]struct{}
	listeners        map[net.Listener]struct{}

	closeMu sync.RWMutex
	closed  bool
}

// NewManager creates a new Manager.
func NewManager(options ...Option) *Manager {
	mgr := &Manager{
		cfg:              getConfig(options...),
		certificateCache: make(map[[2]string]*generatedCertificate),
		connections:      make(map[net.Conn]struct{}),
		listeners:        make(map[net.Listener]struct{}),
	}
	return mgr
}

// Close closes the manager, terminating any connections created by the manager.
func (mgr *Manager) Close() error {
	mgr.closeMu.Lock()
	defer mgr.closeMu.Unlock()

	var err error
	mgr.mu.Lock()
	for conn := range mgr.connections {
		err = errors.Join(err, conn.Close())
	}
	clear(mgr.connections)
	for li := range mgr.listeners {
		err = errors.Join(err, li.Close())
	}
	clear(mgr.listeners)
	mgr.closed = true
	mgr.mu.Unlock()
	return err
}

func (mgr *Manager) addConnection(conn net.Conn) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	mgr.connections[conn] = struct{}{}
}

func (mgr *Manager) addListener(listener net.Listener) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	mgr.listeners[listener] = struct{}{}
}

func (mgr *Manager) removeConnection(conn net.Conn) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	delete(mgr.connections, conn)
}

func (mgr *Manager) removeListener(li net.Listener) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	delete(mgr.listeners, li)
}
