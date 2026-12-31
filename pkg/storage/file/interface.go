package file

import "errors"

var ErrNotFound = errors.New("not found")

type Reader interface {
	Get(key []byte, fn func(value []byte) error) error
}

type Writer interface {
	Delete(key []byte) error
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
