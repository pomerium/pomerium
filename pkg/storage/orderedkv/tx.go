package orderedkv

import (
	"context"
	"fmt"
	"slices"
)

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
		return fmt.Errorf("orderedkv: error initializing: %w", err)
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
