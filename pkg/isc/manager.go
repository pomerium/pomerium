package isc

import (
	"crypto/mldsa"
	"crypto/x509"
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
}

// NewManager creates a new Manager.
func NewManager(options ...Option) *Manager {
	mgr := &Manager{
		cfg:              getConfig(options...),
		certificateCache: make(map[[2]string]*generatedCertificate),
	}
	return mgr
}
