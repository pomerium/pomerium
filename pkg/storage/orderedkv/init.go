package orderedkv

import (
	"fmt"
	"time"

	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/registry"
	"github.com/pomerium/pomerium/pkg/health"
	"github.com/pomerium/pomerium/pkg/storage"
)

func (backend *Backend) init() error {
	backend.initOnce.Do(func() {
		backend.db, backend.initErr = backend.openDatabase()
		if backend.initErr != nil {
			return
		}

		err := backend.db.Update(func(rw ReaderWriter) error {
			err := migrate(rw)
			if err != nil {
				return fmt.Errorf("orderedkv: error migrating database: %w", err)
			}

			backend.serverVersion, err = metadataKeySpace.getServerVersion(rw)
			if err != nil {
				return fmt.Errorf("orderedkv: error getting server version: %w", err)
			}

			backend.earliestRecordVersion, err = recordChangeKeySpace.getFirstVersion(rw)
			if err != nil {
				return fmt.Errorf("orderedkv: error getting earliest record version: %w", err)
			}

			backend.latestRecordVersion, err = recordChangeKeySpace.getLastVersion(rw)
			if err != nil {
				return fmt.Errorf("orderedkv: error getting earliest record version: %w", err)
			}

			return nil
		})
		if err != nil {
			backend.initErr = err
			return
		}

		err = backend.initIndices()
		if err != nil {
			backend.initErr = fmt.Errorf("orderedkv: error initializing indices: %w", err)
			return
		}
	})
	if backend.initErr != nil {
		health.ReportError(
			health.StorageBackend,
			backend.initErr,
			health.StrAttr("backend", "file"),
		)
	} else {
		health.ReportRunning(
			health.StorageBackend,
			health.StrAttr("backend", "file"),
		)
	}
	return backend.initErr
}

func (backend *Backend) initIndices() error {
	return backend.db.Update(func(rw ReaderWriter) error {
		now := time.Now()

		backend.options = make(map[string]*databrokerpb.Options)
		for node, err := range optionsKeySpace.iterate(rw) {
			if err != nil {
				return fmt.Errorf("orderedkv: error iterating over options: %w", err)
			}
			backend.options[node.recordType] = node.options
		}

		backend.recordCIDRIndex = newRecordCIDRIndex()
		for record, err := range recordKeySpace.iterateAll(rw) {
			if err != nil {
				return fmt.Errorf("orderedkv: error iterating over records: %w", err)
			}

			if prefix := storage.GetRecordIndexCIDR(record.GetData()); prefix != nil {
				backend.recordCIDRIndex.add(recordCIDRNode{recordType: record.GetType(), recordID: record.GetId(), prefix: *prefix})
			}
		}

		backend.registryServiceIndex = newRegistryServiceIndex()
		for node, err := range registryServiceKeySpace.iterate(rw) {
			if err != nil {
				return fmt.Errorf("orderedkv: error iterating over registry services: %w", err)
			}
			if node.expiresAt.Before(now) {
				err = registryServiceKeySpace.delete(rw, node.kind, node.endpoint)
				if err != nil {
					return fmt.Errorf("orderedkv: error deleting expired registry service: %w", err)
				}
			} else {
				backend.registryServiceIndex.add(&registry.Service{Kind: node.kind, Endpoint: node.endpoint}, now, node.expiresAt.Sub(now))
			}
		}

		return nil
	})
}
