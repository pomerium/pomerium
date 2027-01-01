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
	db.table.Delete([2][]byte{key, nil})
	return nil
}

func (db *BTreeDatabase) DeleteRange(minKeyInclusive, maxKeyExclusive []byte) error {
	if maxKeyExclusive == nil {
		last, ok := db.table.Back()
		if !ok {
			return nil
		}
		db.table.DrainOptions([2][]byte{minKeyInclusive, nil}, last, btree.DrainOptions{
			NoReturn:     true,
			MaxInclusive: true,
		})
	} else {
		db.table.DrainOptions([2][]byte{minKeyInclusive, nil}, [2][]byte{maxKeyExclusive, nil}, btree.DrainOptions{
			NoReturn: true,
		})
	}
	return nil
}

func (db *BTreeDatabase) Get(key []byte, fn func(value []byte) error) error {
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
			if maxKeyExclusive != nil && bytes.Compare(kv[0], maxKeyExclusive) >= 0 {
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
		for kv := range db.table.Descend([2][]byte{maxKeyExclusive, nil}) {
			// descend is <=, but we want exclusive, so we might skip the first element
			if maxKeyExclusive != nil && bytes.Equal(kv[0], maxKeyExclusive) {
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
	db.table.Set([2][]byte{key, value})
	return nil
}

func (db *BTreeDatabase) Update(fn func(ReaderWriter) error) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	prev := db.table.Clone()
	err := fn(db)
	if err != nil {
		db.table = prev
		return err
	}
	return nil
}

func (db *BTreeDatabase) View(fn func(Reader) error) error {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return fn(db)
}
