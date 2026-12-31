package file

import (
	"errors"

	"github.com/pomerium/pomerium/pkg/pebbleutil"
)

var ErrNotFound = errors.New("not found")

type Reader interface {
	Get(key []byte, fn func(value []byte) error) error
}

type Writer interface {
	Delete(key []byte) error
	DeleteRange(minKeyInclusive, maxKeyExclusive []byte) error
	Set(key, value []byte) error
}

func deletePrefix(w Writer, prefix []byte) error {
	return w.DeleteRange(prefix, pebbleutil.PrefixToUpperBound(prefix))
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
