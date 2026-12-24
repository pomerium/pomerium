package sink

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"

	"github.com/pomerium/pomerium/internal/log"
	healthpb "github.com/pomerium/pomerium/pkg/grpc/health"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

const grpcPeriodicUpdate = 90 * time.Second

type GRPC struct {
	latest      *pendingSnapshot
	batchWindow time.Duration
	sharedKey   func() []byte

	subscribersMu sync.RWMutex
	subscribers   map[string]chan struct{}

	ctx       context.Context
	shutdownC chan struct{}
}

var (
	_ healthv2.HealthSink             = (*GRPC)(nil)
	_ healthpb.HealthNotifierV2Server = (*GRPC)(nil)
)

func NewGRPC(batchWindow time.Duration, sharedKey func() []byte) *GRPC {
	return &GRPC{
		latest:      newPendingSnapshot(),
		batchWindow: batchWindow,
		sharedKey:   sharedKey,
		subscribers: map[string]chan struct{}{},
		ctx:         context.Background(),
		shutdownC:   make(chan struct{}, 1),
	}
}

func (g *GRPC) Run() { go g.broadcastBatches() }

func (g *GRPC) Notify(snap healthv2.Snapshot) { g.latest.store(snap) }

func (g *GRPC) Shutdown(context.Context) {
	close(g.shutdownC)
}

func (g *GRPC) broadcastBatches() {
	for {
		select {
		case <-g.latest.signal:
		case <-g.shutdownC:
			return
		case <-g.ctx.Done():
			return
		}
		select {
		case <-time.After(g.batchWindow):
		case <-g.shutdownC:
			return
		case <-g.ctx.Done():
			return
		}
		select {
		case <-g.latest.signal:
		default:
		}
		g.broadcast()
	}
}

func (g *GRPC) broadcast() {
	g.subscribersMu.RLock()
	defer g.subscribersMu.RUnlock()
	for _, sub := range g.subscribers {
		select {
		case sub <- struct{}{}:
		default:
		}
	}
}

func (g *GRPC) subscribe(id string) <-chan struct{} {
	recv := make(chan struct{}, 1)
	g.subscribersMu.Lock()
	g.subscribers[id] = recv
	g.subscribersMu.Unlock()
	return recv
}

func (g *GRPC) unsubscribe(id string) {
	g.subscribersMu.Lock()
	delete(g.subscribers, id)
	g.subscribersMu.Unlock()
}

func (g *GRPC) SyncHealthV2(_ *healthpb.HealthStreamRequestV2, server grpc.ServerStreamingServer[healthpb.HealthMessageV2]) error {
	id := uuid.New().String()
	ctx := log.Ctx(server.Context()).With().Str("stream-id", id).Logger().WithContext(server.Context())
	if err := grpcutil.RequireSignedJWT(ctx, g.sharedKey()); err != nil {
		log.Ctx(ctx).Err(err).Msg("failed to authorize stream")
		return err
	}

	recv := g.subscribe(id)
	defer g.unsubscribe(id)
	t := time.NewTicker(grpcPeriodicUpdate)
	defer t.Stop()

	if err := server.Send(&healthpb.HealthMessageV2{
		Message: &healthpb.HealthMessageV2_Init{},
	}); err != nil {
		log.Ctx(ctx).Err(err).Msg("failed to send init message")
		return err
	}

	if err := server.Send(snapshotToPbV2(g.latest.load())); err != nil {
		log.Ctx(ctx).Err(err).Msg("failed to send status update")
	}

	for {
		select {
		case <-t.C:
			if err := server.Send(snapshotToPbV2(g.latest.load())); err != nil {
				log.Ctx(ctx).Err(err).Msg("failed to send status update")
			}
		case <-recv:
			if err := server.Send(snapshotToPbV2(g.latest.load())); err != nil {
				log.Ctx(ctx).Err(err).Msg("failed to send status update")
			}
		case <-g.shutdownC:
			if err := server.Send(&healthpb.HealthMessageV2{
				Message: &healthpb.HealthMessageV2_Term{},
			}); err != nil {
				log.Ctx(ctx).Err(err).Msg("failed to send shutdown message")
				return err
			}
			return nil
		case <-g.ctx.Done():
			return nil
		case <-server.Context().Done():
			return nil
		}
	}
}

func snapshotToPbV2(snap healthv2.Snapshot) *healthpb.HealthMessageV2 {
	components := []*healthpb.Component{}
	for _, st := range snap.Results {
		components = append(components, &healthpb.Component{
			ServiceId: string(st.Service),
			Component: st.Component,
			Cond: &healthpb.HealthConditionV2{
				Initialized:        st.Initialized.OK,
				InitializingReason: st.Initialized.Info.Reason,
				Ready:              st.Ready.OK,
				ReadyReason:        st.Ready.Info.Reason,
				Healthy:            st.Healthy.OK,
				HealthyReason:      st.Healthy.Info.Reason,
			},
		})
	}

	return &healthpb.HealthMessageV2{
		Message: &healthpb.HealthMessageV2_Update{
			Update: &healthpb.StatusUpdate{
				Statuses: components,
			},
		},
	}
}
