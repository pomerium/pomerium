package databrokerutil

import (
	"os"

	"google.golang.org/protobuf/types/known/structpb"
)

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

// WithLeaserMetadataField sets the metadata for the leaser config.
func WithLeaserMetadataField(key string, value *structpb.Value) LeaserOption {
	return func(cfg *leaserConfig) {
		if cfg.metadata == nil {
			cfg.metadata = &structpb.Struct{Fields: make(map[string]*structpb.Value)}
		}
		cfg.metadata.Fields[key] = value
	}
}

func getLeaserConfig(options ...LeaserOption) *leaserConfig {
	cfg := new(leaserConfig)
	WithLeaserErrorHandler(func(_ error) {})(cfg)
	if hostname, err := os.Hostname(); err == nil {
		WithLeaserMetadataField("hostname", structpb.NewStringValue(hostname))(cfg)
	}
	for _, option := range options {
		option(cfg)
	}
	return cfg
}
