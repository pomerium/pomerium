package postgres

import (
	"time"

	"github.com/pomerium/pomerium/internal/telemetry"
)

const (
	defaultRegistryTTL = time.Second * 30
)

type config struct {
	registryTTL       time.Duration
	telemetryProvider telemetry.Provider
}

// Option customizes a Backend.
type Option func(*config)

// WithRegistryTTL sets the default registry TTL.
func WithRegistryTTL(ttl time.Duration) Option {
	return func(cfg *config) {
		cfg.registryTTL = ttl
	}
}

func WithTelemetryProvider(telemetryProvider telemetry.Provider) Option {
	return func(cfg *config) {
		cfg.telemetryProvider = telemetryProvider
	}
}

func getConfig(options ...Option) *config {
	cfg := new(config)
	WithRegistryTTL(defaultRegistryTTL)(cfg)
	for _, o := range options {
		o(cfg)
	}
	return cfg
}
