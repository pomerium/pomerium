package databrokerutil

import "google.golang.org/protobuf/types/known/structpb"

type leaserConfig struct {
	errorHandler func(error)
	metadata     *structpb.Struct
}

// A LeaserOption customizes the leaser config.
type LeaserOption = func(cfg *leaserConfig)

// WithLeaserErrorHandler sets the error handler in the leaser config.
func WithLeaserErrorHandler(errorHandler func(error)) LeaserOption {
	return func(cfg *leaserConfig) {
		cfg.errorHandler = errorHandler
	}
}

// WithLeaserMetadata sets the metadata for the leaser config.
func WithLeaserMetadata(metadata *structpb.Struct) LeaserOption {
	return func(cfg *leaserConfig) {
		cfg.metadata = metadata
	}
}

func getLeaserConfig(options ...LeaserOption) *leaserConfig {
	cfg := new(leaserConfig)
	WithLeaserErrorHandler(func(_ error) {})(cfg)
	for _, option := range options {
		option(cfg)
	}
	return cfg
}
