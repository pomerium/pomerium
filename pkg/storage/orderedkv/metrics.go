package orderedkv

import (
	"context"

	"go.opentelemetry.io/otel/metric"
)

func (backend *Backend) registerMetrics() (metric.Registration, error) {
	m := backend.telemetry.GetProvider().Meter("")

	checkpointServerVersion, err := m.Float64ObservableGauge("storage.orderedkv.checkpoint.server_version",
		metric.WithDescription("The last checkpoint server version recorded by the local databroker storage."),
		metric.WithUnit("{version}"))
	if err != nil {
		return nil, err
	}

	checkpointRecordVersion, err := m.Float64ObservableGauge("storage.orderedkv.checkpoint.record_version",
		metric.WithDescription("The last checkpoint record version recorded by the local databroker storage."),
		metric.WithUnit("{version}"))
	if err != nil {
		return nil, err
	}

	return m.RegisterCallback(
		func(ctx context.Context, o metric.Observer) error {
			backend.mu.RLock()
			var serverVersion, recordVersion uint64
			_ = backend.db.View(func(r Reader) error {
				var err error
				serverVersion, recordVersion, err = backend.getCheckpointLocked(r)
				return err
			})
			backend.mu.RUnlock()

			o.ObserveFloat64(checkpointServerVersion, float64(serverVersion))
			o.ObserveFloat64(checkpointRecordVersion, float64(recordVersion))
			return nil
		}, checkpointServerVersion, checkpointRecordVersion,
	)
}
