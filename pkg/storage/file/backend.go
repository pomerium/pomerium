package file

import (
	"fmt"

	"github.com/pomerium/pomerium/pkg/storage/orderedkv"
	"github.com/pomerium/pomerium/pkg/telemetry"
)

func New(telemetryProvider telemetry.Provider, dsn string) *orderedkv.Backend {
	return orderedkv.New(telemetryProvider, func() (orderedkv.Database, error) {
		db, err := openPebbleDatabase(dsn)
		if err != nil {
			return nil, err
		}
		db.metricRegistration, err = db.registerMetrics(telemetryProvider)
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("pebble: error registering metrics: %w", err)
		}
		return db, nil
	})
}
