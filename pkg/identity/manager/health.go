package manager

import (
	"context"

	"github.com/pomerium/pomerium/pkg/databrokerutil"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

var _ healthv2.ServiceEvaluator = (*Manager)(nil)

func (mgr *Manager) Service() healthv2.ServiceID {
	// this runs as a lease on the databroker
	return healthv2.ServiceDataBroker
}

func (mgr *Manager) Component() string {
	return "identity"
}

func (mgr *Manager) Initialized(context.Context) (bool, healthv2.Info) {
	return true, healthv2.Info{}
}

func (mgr *Manager) Ready(context.Context) (bool, healthv2.Info) {
	if mgr.shutdownRequested.Load() {
		return false, healthv2.Info{Reason: "shutdown requested"}
	}
	if !mgr.running.Load() {
		return false, healthv2.Info{Reason: "identity manager not running"}
	}
	switch mgr.leaser.Load().State() {
	case databrokerutil.LeaseAcquiring:
		return false, healthv2.Info{Reason: "acquiring identity manager lease..."}
	case databrokerutil.LeaseHeld:
		return true, healthv2.Info{Details: map[string]string{"lease": "held"}}
	case databrokerutil.LeaseHeldElsewhere:
		return true, healthv2.Info{Details: map[string]string{"lease": "standby"}}
	default:
		return true, healthv2.Info{}
	}
}

func (mgr *Manager) Healthy(context.Context) (bool, healthv2.Info) {
	running := mgr.running.Load()
	if mgr.shutdownRequested.Load() {
		return !running, healthv2.Info{}
	}
	if !running {
		return false, healthv2.Info{Reason: "identity manager not running"}
	}
	return true, healthv2.Info{}
}

func (mgr *Manager) OnShutdown(context.Context, error) {
	mgr.shutdownRequested.Store(true)
}
