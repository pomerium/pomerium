//go:build !linux

package pomerium

import (
	"context"

	"github.com/pomerium/pomerium/config"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
	"github.com/pomerium/pomerium/pkg/health/v2/sink"
)

func setupSdNotify(context.Context, sink.ProgressPoller, *config.Config) (healthv2.HealthSink, bool) {
	return nil, false
}
