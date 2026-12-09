package isc

type config struct {
	preSharedKey []byte
}

// An Option customizes the config.
type Option func(cfg *config)

// WithPreSharedKey sets the pre-shared-key to use.
func WithPreSharedKey(preSharedKey []byte) Option {
	return func(cfg *config) {
		cfg.preSharedKey = preSharedKey
	}
}

func getConfig(options ...Option) *config {
	cfg := new(config)
	for _, option := range options {
		option(cfg)
	}
	return cfg
}
