// Package inmemory contains an in-memory implementation of the databroker backend.
package inmemory

import (
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/storage/file"
)

// New creates a new in-memory backend storage.
func New(telemetryProvider telemetry.Provider) storage.Backend {
	return file.New(telemetryProvider, "memory://")
}
