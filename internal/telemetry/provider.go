package telemetry

import "github.com/pomerium/pomerium/pkg/telemetry"

// Provider is an alias for [telemetry.Provider].
type Provider = telemetry.Provider

// These are re-exported so that internal code only needs to import this package.
// They are variables instead of wrapper functions so that NewProvider still
// records its actual caller as the place the provider was created.
var (
	CombineProviders     = telemetry.CombineProviders
	NewNoopProvider      = telemetry.NewNoopProvider
	NewProvider          = telemetry.NewProvider
	WithMetricAttributes = telemetry.WithMetricAttributes
)
