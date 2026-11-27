package tsrouter

import (
	"context"
	"crypto/tls"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/rs/zerolog"
	oteltrace "go.opentelemetry.io/otel/trace"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/pkg/grpc"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

// A TSRouter routes traffic from tailscale to Pomerium.
type TSRouter interface {
	OnConfigChange(cfg *config.Config)
	Run(ctx context.Context) error
}

type tsRouter struct {
	telemetry      telemetry.Component
	databrokerConn grpc.CachedOutboundGRPClientConn
	tsRouterConfig *tsRouterConfig

	mu        sync.Mutex
	runCtx    context.Context
	cfg       *config.Config
	listeners map[string]*tsListener // by hostname

	listenersEnabled atomic.Bool
	listenerSnapshot atomic.Pointer[[]healthv2.Evaluator]
}

// New creates a new TSRouter.
func New(tracerProvider oteltrace.TracerProvider, options ...Option) TSRouter {
	return &tsRouter{
		telemetry:      *telemetry.NewComponent(tracerProvider, zerolog.DebugLevel, "tsrouter"),
		databrokerConn: grpc.CachedOutboundGRPClientConn{Name: "tsrouter"},
		tsRouterConfig: getTSRouterConfig(options...),
		listeners:      make(map[string]*tsListener),
	}
}

func (r *tsRouter) OnConfigChange(cfg *config.Config) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.cfg = cfg
	r.updateLocked()
}

func (r *tsRouter) Run(ctx context.Context) error {
	r.mu.Lock()
	r.runCtx = ctx
	r.updateLocked()
	r.mu.Unlock()

	<-ctx.Done()

	r.mu.Lock()
	r.runCtx = nil
	r.cfg = nil
	r.updateLocked()
	r.mu.Unlock()

	// Run only exits once ctx is done, which is a normal shutdown.
	return nil
}

func (r *tsRouter) updateLocked() {
	// tailscale routing is disabled, stop any listeners and return
	if r.cfg == nil || r.runCtx == nil ||
		!r.cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagTailscale) {
		for _, li := range r.listeners {
			li.Stop()
		}
		clear(r.listeners)
		r.listenersEnabled.Store(false)
		return
	}
	r.listenersEnabled.Store(true)

	// tailscale routing is enabled, start listeners
	ctx, op := r.telemetry.Start(r.runCtx, "update")
	defer op.Complete()

	sharedKey, err := r.cfg.Options.GetSharedKey()
	if err != nil {
		_ = op.Failure(fmt.Errorf("failed to get shared key: %w", err))
		return
	}

	certificates, err := getCertificates(r.cfg)
	if err != nil {
		_ = op.Failure(fmt.Errorf("failed to get certificates: %w", err))
		return
	}

	cc, err := r.databrokerConn.Get(r.runCtx, &grpc.OutboundOptions{
		OutboundPort: r.cfg.OutboundPort,
		SignedJWTKey: sharedKey,
	})
	if err != nil {
		_ = op.Failure(fmt.Errorf("failed to get databroker client connection: %w", err))
		return
	}

	newListeners := map[string]*tsListener{}
	for _, s := range r.cfg.Options.TailscaleListeners.Value {
		newListeners[s.Hostname.Value] = newTSListener(r.telemetry.GetTracerProvider(), r.cfg, s, r.tsRouterConfig, cc, certificates)
	}

	var wg sync.WaitGroup

	listenerSnapshot := []healthv2.Evaluator{}
	// stop listeners
	for h, ol := range r.listeners {
		nl, ok := newListeners[h]
		if ok && ol.Equal(nl) {
			ol.certificates.Store(new(certificates))
			listenerSnapshot = append(listenerSnapshot, ol)
			continue
		}
		log.Ctx(ctx).Info().Str("hostname", ol.Settings.Hostname.Value).Msg("stopping tailscale listener")
		wg.Go(ol.Stop)
		delete(r.listeners, h)
	}
	wg.Wait()

	// start listeners

	for h, nl := range newListeners {
		_, ok := r.listeners[h]
		if ok {
			continue
		}
		log.Ctx(ctx).Info().Str("hostname", nl.Settings.Hostname.Value).Msg("starting tailscale listener")
		wg.Go(func() { nl.Start(r.runCtx) })
		r.listeners[h] = nl
		listenerSnapshot = append(listenerSnapshot, nl)
	}
	r.listenerSnapshot.Store(&listenerSnapshot)

	wg.Wait()
}

var _ healthv2.Evaluator = (*tsRouter)(nil)

func (r *tsRouter) Initialized(ctx context.Context) (bool, healthv2.Info) {
	if !r.listenersEnabled.Load() {
		return true, healthv2.Info{}
	}
	snaps := r.listenerSnapshot.Load()
	if snaps == nil {
		return false, healthv2.Info{Reason: "no tailscale listeners running"}
	}
	for _, snap := range *snaps {
		init, info := snap.Initialized(ctx)
		if !init {
			return false, info
		}
	}
	return true, healthv2.Info{}
}

func (r *tsRouter) Ready(ctx context.Context) (bool, healthv2.Info) {
	if !r.listenersEnabled.Load() {
		return true, healthv2.Info{}
	}
	snaps := r.listenerSnapshot.Load()
	if snaps == nil {
		return false, healthv2.Info{Reason: "no tailscale listeners running"}
	}
	for _, snap := range *snaps {
		init, info := snap.Ready(ctx)
		if !init {
			return false, info
		}
	}
	return true, healthv2.Info{}
}

func (r *tsRouter) Healthy(ctx context.Context) (bool, healthv2.Info) {
	if !r.listenersEnabled.Load() {
		return true, healthv2.Info{}
	}
	snaps := r.listenerSnapshot.Load()
	if snaps == nil {
		return false, healthv2.Info{Reason: "no tailscale listeners running"}
	}
	for _, snap := range *snaps {
		init, info := snap.Healthy(ctx)
		if !init {
			return false, info
		}
	}
	return true, healthv2.Info{}
}

func (r *tsRouter) OnShutdown(ctx context.Context, shutdownError error) {
	snaps := r.listenerSnapshot.Load()
	if snaps == nil {
		return
	}
	for _, snap := range *snaps {
		snap.OnShutdown(ctx, shutdownError)
	}
}

func getCertificates(cfg *config.Config) ([]tls.Certificate, error) {
	certs, err := cfg.AllCertificates()
	if err != nil {
		return nil, fmt.Errorf("error loading certificates: %w", err)
	}
	catchAll, err := cfg.GenerateCatchAllCertificate()
	if err != nil {
		return nil, fmt.Errorf("error generating catch-all certificate: %w", err)
	}
	return append(slices.Clone(certs), *catchAll), nil
}
