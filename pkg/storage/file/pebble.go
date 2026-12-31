package file

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/pebble/v2"

	"github.com/pomerium/pomerium/internal/fileutil"
	"github.com/pomerium/pomerium/internal/log"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/registry"
	"github.com/pomerium/pomerium/pkg/health"
	"github.com/pomerium/pomerium/pkg/pebbleutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

// OpenPebbleDB opens a pebble db for the given dsn string.
func OpenPebbleDB(dsn string) (*pebble.DB, error) {
	// pick a default location
	if dsn == "" || dsn == "file:" || dsn == "file://" {
		dsn = "file://" + filepath.Join(fileutil.DataDir(), "databroker")
	}

	// support bare paths
	if strings.HasPrefix(dsn, "/") {
		dsn = "file://" + dsn
	}

	u, err := url.Parse(dsn)
	if err != nil {
		return nil, fmt.Errorf("pebble: invalid dsn, expected url: %w", err)
	}

	switch u.Scheme {
	case "memory":
		return pebbleutil.MustOpenMemory(nil), nil
	case "file":
		log.Info().Str("path", u.Path).Msg("pebble: opening database")
		db, err := pebbleutil.Open(u.Path, nil)
		if err != nil {
			return nil, fmt.Errorf("pebble: error opening database at %s: %w", u.Path, err)
		}
		return db, nil
	default:
		return nil, fmt.Errorf("pebble: unknown dsn scheme: %s", u.Scheme)
	}
}

func (backend *Backend) init() error {
	backend.initOnce.Do(func() {
		backend.db, backend.initErr = OpenPebbleDB(backend.dsn)
		if backend.initErr != nil {
			return
		}

		rw := pebbleReaderWriter(backend.db)

		err := migrate(rw)
		if err != nil {
			backend.initErr = fmt.Errorf("pebble: error migrating database: %w", err)
			return
		}

		backend.serverVersion, err = metadataKeySpace.getServerVersion(rw)
		if err != nil {
			backend.initErr = fmt.Errorf("pebble: error getting server version: %w", err)
			return
		}

		backend.earliestRecordVersion, err = recordChangeKeySpace.getFirstVersion(rw)
		if err != nil {
			backend.initErr = fmt.Errorf("pebble: error getting earliest record version: %w", err)
			return
		}

		backend.latestRecordVersion, err = recordChangeKeySpace.getLastVersion(rw)
		if err != nil {
			backend.initErr = fmt.Errorf("pebble: error getting earliest record version: %w", err)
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
	batch := backend.db.NewIndexedBatch()
	defer func() { _ = batch.Close() }()

	now := time.Now()
	rw := pebbleReaderWriter(batch)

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

	err := batch.Commit(nil)
	if err != nil {
		return fmt.Errorf("pebble: error committing changes: %w", err)
	}

	return nil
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

	err = fn(readOnlyTransaction{pebbleReader(backend.db)})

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

	batch := backend.db.NewIndexedBatch()

	tx := &readWriteTransaction{ReaderWriter: pebbleReaderWriter(batch)}
	err = fn(tx)
	if err != nil {
		_ = batch.Close()
		return err
	}

	err = batch.Commit(nil)
	if err != nil {
		return fmt.Errorf("pebble: error committing: %w", err)
	}

	for _, f := range slices.Backward(tx.onCommitCallbacks) {
		f()
	}

	return err
}

type pebbleDatabase struct {
	mu sync.RWMutex
	db *pebble.DB
}

func newPebbleDatabase(db *pebble.DB) Database {
	return &pebbleDatabase{db: db}
}

func (db *pebbleDatabase) Update(fn func(ReaderWriter) error) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	batch := db.db.NewIndexedBatch()
	err := fn(pebbleReaderWriter(batch))
	if err != nil {
		return err
	}

	err = batch.Commit(nil)
	if err != nil {
		return err
	}

	return nil
}

func (db *pebbleDatabase) View(fn func(Reader) error) error {
	db.mu.RLock()
	defer db.mu.RUnlock()

	return fn(pebbleReader(db.db))
}

type pebbleImpl struct {
	r pebble.Reader
	w pebble.Writer
}

func pebbleReader(r pebble.Reader) Reader {
	return pebbleImpl{r: r}
}

func pebbleReaderWriter(rw interface {
	pebble.Reader
	pebble.Writer
},
) ReaderWriter {
	return pebbleImpl{r: rw, w: rw}
}

func pebbleWriter(w pebble.Writer) Writer {
	return pebbleImpl{w: w}
}

func (i pebbleImpl) Delete(key []byte) error {
	return i.w.Delete(key, nil)
}

func (i pebbleImpl) DeleteRange(minKeyInclusive, maxKeyExclusive []byte) error {
	return i.w.DeleteRange(minKeyInclusive, maxKeyExclusive, nil)
}

func (i pebbleImpl) Get(key []byte, fn func(value []byte) error) error {
	v, c, err := i.r.Get(key)
	if errors.Is(err, pebble.ErrNotFound) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	err = fn(v)
	_ = c.Close()
	return err
}

func (i pebbleImpl) Iterate(minKeyInclusive, maxKeyExclusive []byte) iter.Seq2[[2][]byte, error] {
	return pebbleutil.Iterate(i.r, &pebble.IterOptions{
		LowerBound: minKeyInclusive,
		UpperBound: maxKeyExclusive,
	}, func(it *pebble.Iterator) ([2][]byte, error) {
		return [2][]byte{it.Key(), it.Value()}, nil
	})
}

func (i pebbleImpl) IterateReversed(minKeyInclusive, maxKeyExclusive []byte) iter.Seq2[[2][]byte, error] {
	return pebbleutil.IterateReversed(i.r, &pebble.IterOptions{
		LowerBound: minKeyInclusive,
		UpperBound: maxKeyExclusive,
	}, func(it *pebble.Iterator) ([2][]byte, error) {
		return [2][]byte{it.Key(), it.Value()}, nil
	})
}

func (i pebbleImpl) Set(key, value []byte) error {
	return i.w.Set(key, value, nil)
}
