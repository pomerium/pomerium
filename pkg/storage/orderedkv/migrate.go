package orderedkv

import (
	"errors"
	"fmt"

	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func migrate(rw ReaderWriter) error {
	migrations := []func() error{
		func() error {
			return errors.Join(
				metadataKeySpace.setServerVersion(rw, cryptutil.NewRandomUInt64()),
			)
		},
		func() error {
			return errors.Join(
				metadataKeySpace.setCheckpointServerVersion(rw, 0),
				metadataKeySpace.setCheckpointRecordVersion(rw, 0),
			)
		},
	}

	current, err := metadataKeySpace.getMigration(rw)
	if errors.Is(err, ErrNotFound) {
		current = 0
	} else if err != nil {
		return fmt.Errorf("orderedkv: error getting migration version: %w", err)
	}

	for i := current; i < uint64(len(migrations)); i++ {
		err = migrations[i]()
		if err != nil {
			return fmt.Errorf("orderedkv: error migrating to version %d: %w", i+1, err)
		}

		err = metadataKeySpace.setMigration(rw, i+1)
		if err != nil {
			return fmt.Errorf("orderedkv: error setting migration version %d: %w", i+1, err)
		}
	}

	return nil
}
