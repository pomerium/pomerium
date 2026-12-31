package file

import (
	"github.com/pomerium/pomerium/pkg/storage/orderedkv"
	"github.com/pomerium/pomerium/pkg/telemetry"
)

func New(telemetryProvider telemetry.Provider, dsn string) *orderedkv.Backend {
	return orderedkv.New(telemetryProvider, func() (orderedkv.Database, error) {
		db, err := openPebbleDatabase(dsn)
		if err != nil {
			return nil, err
		}
		db.registerMetrics(telemetryProvider)
		return db, nil
	})
}
