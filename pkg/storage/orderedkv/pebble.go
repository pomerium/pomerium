package orderedkv

import (
	"context"
	"fmt"
	"slices"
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
				return fmt.Errorf("pebble: error migrating database: %w", err)
			}

			backend.serverVersion, err = metadataKeySpace.getServerVersion(rw)
			if err != nil {
				return fmt.Errorf("pebble: error getting server version: %w", err)
			}

			backend.earliestRecordVersion, err = recordChangeKeySpace.getFirstVersion(rw)
			if err != nil {
				return fmt.Errorf("pebble: error getting earliest record version: %w", err)
			}

			backend.latestRecordVersion, err = recordChangeKeySpace.getLastVersion(rw)
			if err != nil {
				return fmt.Errorf("pebble: error getting earliest record version: %w", err)
			}

			return nil
		})
		if err != nil {
			backend.initErr = err
			return
		}

		err = backend.initIndices()
		if err != nil {
			backend.initErr = fmt.Errorf("pebble: error initializing indices: %w", err)
			return
		}

		backend.metricRegistration, err = backend.registerMetrics()
		if err != nil {
			backend.initErr = fmt.Errorf("pebble: error registering metrics: %w", err)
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
				return fmt.Errorf("pebble: error iterating over options: %w", err)
			}
			backend.options[node.recordType] = node.options
		}

		backend.recordCIDRIndex = newRecordCIDRIndex()
		for record, err := range recordKeySpace.iterateAll(rw) {
			if err != nil {
				return fmt.Errorf("pebble: error iterating over records: %w", err)
			}

			if prefix := storage.GetRecordIndexCIDR(record.GetData()); prefix != nil {
				backend.recordCIDRIndex.add(recordCIDRNode{recordType: record.GetType(), recordID: record.GetId(), prefix: *prefix})
			}
		}

		backend.registryServiceIndex = newRegistryServiceIndex()
		for node, err := range registryServiceKeySpace.iterate(rw) {
			if err != nil {
				return fmt.Errorf("pebble: error iterating over registry services: %w", err)
			}
			if node.expiresAt.Before(now) {
				err = registryServiceKeySpace.delete(rw, node.kind, node.endpoint)
				if err != nil {
					return fmt.Errorf("pebble: error deleting expired registry service: %w", err)
				}
			} else {
				backend.registryServiceIndex.add(&registry.Service{Kind: node.kind, Endpoint: node.endpoint}, now, node.expiresAt.Sub(now))
			}
		}

		return nil
	})
}

type readOnlyTransaction struct {
	Reader
}

func (backend *Backend) withReadOnlyTransaction(fn func(tx readOnlyTransaction) error) error {
	err := backend.init()
	if err != nil {
		return fmt.Errorf("pebble: error initializing: %w", err)
	}

	backend.mu.RLock()
	defer backend.mu.RUnlock()

	select {
	case <-backend.closeCtx.Done():
		return context.Cause(backend.closeCtx)
	default:
	}

	err = backend.db.View(func(r Reader) error {
		return fn(readOnlyTransaction{r})
	})

	return err
}

type readWriteTransaction struct {
	ReaderWriter

	onCommitCallbacks []func()
}

func (tx *readWriteTransaction) onCommit(callback func()) {
	tx.onCommitCallbacks = append(tx.onCommitCallbacks, callback)
}

func (backend *Backend) withReadWriteTransaction(fn func(tx *readWriteTransaction) error) error {
	err := backend.init()
	if err != nil {
		return fmt.Errorf("pebble: error initializing: %w", err)
	}

	backend.mu.Lock()
	defer backend.mu.Unlock()

	select {
	case <-backend.closeCtx.Done():
		return context.Cause(backend.closeCtx)
	default:
	}

	var tx readWriteTransaction
	err = backend.db.Update(func(rw ReaderWriter) error {
		tx.ReaderWriter = rw
		return fn(&tx)
	})
	if err != nil {
		return err
	}

	for _, f := range slices.Backward(tx.onCommitCallbacks) {
		f()
	}

	return err
}
