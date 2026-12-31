package orderedkv

import (
	"bytes"
	"iter"
	"sync"

	"github.com/tidwall/btree/v2"
)

type BTreeDatabase struct {
	mu    sync.RWMutex
	table *btree.Table[[2][]byte]
}

func NewBTreeDatabase() *BTreeDatabase {
	return &BTreeDatabase{
		table: btree.NewTableOptions(btree.TableOptions[[2][]byte]{
			Compare: func(b1, b2 [2][]byte) int {
				return bytes.Compare(b1[0], b2[0])
			},
		}),
	}
}

func (db *BTreeDatabase) Close() error {
	return nil
}

func (db *BTreeDatabase) Delete(key []byte) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	db.table.Delete([2][]byte{key, nil})
	return nil
}

func (db *BTreeDatabase) DeleteRange(minKeyInclusive, maxKeyExclusive []byte) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	db.table.Drain([2][]byte{minKeyInclusive}, [2][]byte{maxKeyExclusive})
	return nil
}

func (db *BTreeDatabase) Get(key []byte, fn func(value []byte) error) error {
	db.mu.RLock()
	defer db.mu.RUnlock()

	kv, ok := db.table.Lookup([2][]byte{key, nil})
	if !ok {
		return ErrNotFound
	}
	return fn(kv[1])
}

func (db *BTreeDatabase) Iterate(minKeyInclusive, maxKeyExclusive []byte) iter.Seq2[[2][]byte, error] {
	return func(yield func([2][]byte, error) bool) {
		db.mu.RLock()
		defer db.mu.RUnlock()

		for kv := range db.table.Ascend([2][]byte{minKeyInclusive, nil}) {
			if bytes.Compare(kv[0], maxKeyExclusive) >= 0 {
				break
			}
			if !yield(kv, nil) {
				return
			}
		}
	}
}

func (db *BTreeDatabase) IterateReversed(minKeyInclusive, maxKeyExclusive []byte) iter.Seq2[[2][]byte, error] {
	return func(yield func([2][]byte, error) bool) {
		db.mu.RLock()
		defer db.mu.RUnlock()

		for kv := range db.table.Descend([2][]byte{maxKeyExclusive, nil}) {
			// descend is <=, but we want exclusive, so we might skip the first element
			if bytes.Equal(kv[0], maxKeyExclusive) {
				continue
			}
			if bytes.Compare(kv[0], minKeyInclusive) < 0 {
				break
			}
			if !yield(kv, nil) {
				return
			}
		}
	}
}

func (db *BTreeDatabase) Set(key, value []byte) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	db.table.Set([2][]byte{key, value})
	return nil
}

func (db *BTreeDatabase) Update(fn func(ReaderWriter) error) error {
	return fn(db)
}

func (db *BTreeDatabase) View(fn func(Reader) error) error {
	return fn(db)
}
