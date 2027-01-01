package orderedkv

import (
	"errors"
	"iter"
)

var ErrNotFound = errors.New("not found")

type Reader interface {
	Get(key []byte, fn func(value []byte) error) error
	// Iterate iterates over all the key-value pairs in lexicographical order.
	// The range is defined from the minimum key to the maximum key. The minimum
	// key is inclusive. The maximum key is exclusive. A nil maximum key is treated
	// as the last key in the collection (inclusive).
	Iterate(minKeyInclusive, maxKeyExclusive []byte) iter.Seq2[[2][]byte, error]
	// IterateReversed is like Iterate but in reverse order.
	IterateReversed(minKeyInclusive, maxKeyExclusive []byte) iter.Seq2[[2][]byte, error]
}

type Writer interface {
	Delete(key []byte) error
	DeleteRange(minKeyInclusive, maxKeyExclusive []byte) error
	Set(key, value []byte) error
}

type ReaderWriter interface {
	Reader
	Writer
}

type Database interface {
	Close() error
	Update(fn func(ReaderWriter) error) error
	View(fn func(Reader) error) error
}

func deletePrefix(w Writer, prefix []byte) error {
	return w.DeleteRange(prefix, prefixToUpperBound(prefix))
}

func convert[From any, To any](seq iter.Seq2[From, error], fn func(From) (To, bool, error)) iter.Seq2[To, error] {
	return func(yield func(To, error) bool) {
		for from, err := range seq {
			var zero To
			if err != nil {
				yield(zero, err)
				return
			}

			to, ok, err := fn(from)
			if err != nil {
				yield(zero, err)
				return
			} else if !ok {
				continue
			}

			if !yield(to, nil) {
				return
			}
		}
	}
}

func get[T any](r Reader, key []byte, fn func(value []byte) (T, error)) (T, error) {
	var t T
	err := r.Get(key, func(value []byte) error {
		var err error
		t, err = fn(value)
		return err
	})
	return t, err
}

func prefixToUpperBound(prefix []byte) []byte {
	upperBound := make([]byte, len(prefix))
	copy(upperBound, prefix)
	for i := len(upperBound) - 1; i >= 0; i-- {
		upperBound[i] = upperBound[i] + 1
		if upperBound[i] != 0 {
			return upperBound[:i+1]
		}
	}
	return nil // no upper-bound
}
