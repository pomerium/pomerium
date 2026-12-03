// Package healthv2 reports the health of Pomerium components to sinks.
// Nothing in this package exits the process.
package healthv2

import (
	"context"
)

// ServiceEvaluator must be safe for concurrent use. It is an Evaluator
// for a logical unit inside one of the Pomerium services.
// See the guidelines for Evaluator.
type ServiceEvaluator interface {
	// Service returns which Pomerium service the health evaluator corresponds to.
	Service() ServiceID
	// Human readable and unique string to identify what this evaluator measures.
	Component() string

	Evaluator
}

// Evaluator helps report the status of a Pomerium instance to a variety of Orchestration frameworks.
// The status updates they provide are directly used to automatically balance traffic, detect unrecoverable
// failures and generally help with availability and graceful shutdown/failover.
//
// Evaluators MUST report the runtime state; an invalid config change is not a health failure if Pomerium
// continues to operate successfully from the previous config state.
//
// In practice, Evaluators are continuously polled and aggregated by the health
// manager, which reports their aggregated statuses to the registered health sinks, which individually
// handle communication to a specific orchestration framework.
//
// All methods on this interface MUST be non-blocking and MUST be safe for concurrent use.
//
// With the exception of the OnShutdown hook, the methods MUST also respect context cancellation.
type Evaluator interface {
	// Initialized reports true IF AND ONLY IF the component has finished the
	// initialization it needs to operate from its last known (storage) state. Initialized MUST NOT return true until the component is ready to serve
	// incoming traffic.
	//
	// Sinks treat initialization as a one-time event. Most orchestrator implementations stop checking
	// Initialized after it first reports true, for example the Kubernetes startup probe and
	// sd_notify's READY=1 notification. Implementations are not required to keep reporting true after the first true,
	// but must account for the fact that subsequent results may be ignored.
	Initialized(ctx context.Context) (bool, Info)
	// Ready reports true IF AND ONLY IF the component can serve downstream traffic.
	// An implementation consistently reporting not ready should assume that the entire Pomerium
	// instance is removed from the set of available endpoints to serve traffic
	// and will receive no new traffic until it reports ready once again.
	//
	// A degraded component that is still capable of serving most requests should still be generally
	// considered ready. For example, an out of date cache still serves existing users while a
	// few new users fail. Reporting not ready in this scenario may impact more traffic
	// than not.
	//
	// After shutdown is requested, orchestrations may remove instances from receiving traffic
	// immediately. Implementations should still report ready until they are no longer available to serve traffic
	// during shutdown (note that part of shutdown is gracefully draining connections).
	Ready(ctx context.Context) (bool, Info)
	// Healthy reports false IF AND ONLY IF the component is in a state it
	// cannot recover from and Pomerium requires it to operate. Kubernetes uses
	// Healthy for the liveness probe and restarts the container when it fails.
	//
	// Healthy may also report false for a persistent transient failure. The
	// implementation needs to make a judgement call on whether the transient failure impacts operations
	// enough that restarting the instance from scratch would be better.
	//
	// During shutdown, Healthy must report true IF AND ONLY IF graceful shutdown is progressing without errors.
	// Orchestrators typically have a window of time during which Pomerium is allowed to gracefully shut down.
	// They keep checking health and kill the process if the probe consistently reports unhealthy.
	Healthy(ctx context.Context) (bool, Info)

	// OnShutdown is called once, when Pomerium starts shutting down.
	// By the time this method is called, services are expected to be initiating their graceful cleanup.
	// This method should NOT be used to initiate graceful cleanup.
	//
	// OnShutdown is passed the same context used to run Pomerium, which may already be cancelled when OnShutdown is called.
	// For convenience the context.Cause is also passed as an argument via shutdownErr.
	OnShutdown(ctx context.Context, shutdownErr error)
}

// HealthSink receives status from the health Manager, and reports to specific Orchestrators.
type HealthSink interface {
	// Run starts the health sink. It must be non-blocking.
	Run()
	// Notify must not block. It is called only when the snapshot differs from
	// the previous one.
	Notify(Snapshot)
	// Shutdown takes the shutdown ctx and is meant to be called from
	// context.AfterFunc on it by the code that registers the sink. Notify may
	// still be called afterwards.
	// Some implementations may choose to continue reporting status to Orchestrators.
	Shutdown(ctx context.Context)
}

type ServiceID string

const (
	ServiceAuthenticate ServiceID = "Authenticate"
	ServiceAuthorize    ServiceID = "Authorize"
	ServiceControlPlane ServiceID = "ControlPlane"
	ServiceDataBroker   ServiceID = "DataBroker"
	ServiceProxy        ServiceID = "Proxy"
)

// Info is reported by Evaluator and consumed by HelathSink.
type Info struct {
	// Reason is the details around the state reported by an Evaluator
	Reason string
	// Details is metadata about the evaluator's current state.
	// This can hold true/false conditions and other metadata.
	// For example, {"role": "follower"} for a clustered databroker server.
	Details map[string]string
}
