package isc

type Manager struct {
	cfg *config
}

// NewManager creates a new Manager.
func NewManager(options ...Option) *Manager {
	return &Manager{
		cfg: getConfig(options...),
	}
}
