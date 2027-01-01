package databroker

import (
	"context"
	"sync/atomic"

	"go.opentelemetry.io/otel/metric"

	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
)

// clusteredFollowerServerMetrics reports how far a follower has synced from the
// leader. The metrics are only reported between register and unregister, so that
// a node which stops being a follower doesn't keep reporting old versions.
type clusteredFollowerServerMetrics struct {
	// The checkpoint is kept in memory because metric callbacks run with the
	// meter provider locked. Querying the local server from a callback could
	// deadlock, because it registers its own metrics while holding locks.
	checkpoint   atomic.Pointer[databrokerpb.Checkpoint]
	registration metric.Registration
}

func (m *clusteredFollowerServerMetrics) register(meterProvider metric.MeterProvider) error {
	meter := meterProvider.Meter("")

	// server versions are random uint64s, which can overflow an int64
	serverVersion, err := meter.Float64ObservableGauge("databroker.clustered_follower.server_version",
		metric.WithDescription("The leader server version the follower last synced."),
		metric.WithUnit("{version}"))
	if err != nil {
		return err
	}

	recordVersion, err := meter.Float64ObservableGauge("databroker.clustered_follower.record_version",
		metric.WithDescription("The leader record version the follower last synced."),
		metric.WithUnit("{version}"))
	if err != nil {
		return err
	}

	m.registration, err = meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		if checkpoint := m.checkpoint.Load(); checkpoint != nil {
			o.ObserveFloat64(serverVersion, float64(checkpoint.GetServerVersion()))
			o.ObserveFloat64(recordVersion, float64(checkpoint.GetRecordVersion()))
		}
		return nil
	}, serverVersion, recordVersion)
	return err
}

func (m *clusteredFollowerServerMetrics) unregister() error {
	if m.registration == nil {
		return nil
	}
	return m.registration.Unregister()
}
