package pebble

import (
	"errors"
	"iter"
	"sync"

	"github.com/cockroachdb/pebble/v2"

	"github.com/pomerium/pomerium/pkg/pebbleutil"
	"github.com/pomerium/pomerium/pkg/storage/file"
)

type pebbleDatabase struct {
	mu sync.RWMutex
	db *pebble.DB
}

func newPebbleDatabase(db *pebble.DB) file.Database {
	return &pebbleDatabase{db: db}
}

func (db *pebbleDatabase) Update(fn func(file.ReaderWriter) error) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	batch := db.db.NewIndexedBatch()
	err := fn(pebbleImpl{r: batch, w: batch})
	if err != nil {
		return err
	}

	err = batch.Commit(nil)
	if err != nil {
		return err
	}

	return nil
}

func (db *pebbleDatabase) View(fn func(file.Reader) error) error {
	db.mu.RLock()
	defer db.mu.RUnlock()

	return fn(pebbleImpl{r: db.db})
}

type pebbleImpl struct {
	r pebble.Reader
	w pebble.Writer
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
		return file.ErrNotFound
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
