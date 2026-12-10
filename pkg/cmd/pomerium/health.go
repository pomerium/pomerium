package pomerium

import (
	"context"
	"time"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
	"github.com/pomerium/pomerium/pkg/health/v2/sink"
)

const healthGRPCBatchWindow = 15 * time.Second

func newHealthGRPCSink(src config.Source) *sink.GRPC {
	return sink.NewGRPC(healthGRPCBatchWindow, func() []byte {
		key, err := src.GetConfig().Options.GetSharedKey()
		if err != nil {
			log.Error().Err(err).Msg("health stream: failed to load shared key")
		}
		return key
	})
}

func (p *Pomerium) startHealthManager(
	ctx context.Context,
	evaluators []healthv2.ServiceEvaluator,
	sinks []healthv2.HealthSink,
) {
	for _, e := range evaluators {
		p.healthMgr.RegisterEvaluator(e)
	}
	for _, s := range sinks {
		p.healthMgr.RegisterSink(s)
		context.AfterFunc(ctx, func() { s.Shutdown(ctx) })
	}
	go p.healthMgr.Run(ctx)
}
