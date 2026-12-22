package bucket

import (
	"context"
	"errors"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/storage"
)

// Import copies every record from src into an empty bucket. Stop every
// replica that writes to src first; records written to src later are not
// copied.
func Import(ctx context.Context, src storage.Backend, dst *Backend) (int, error) {
	_, _, existing, err := dst.SyncLatest(ctx, "", nil)
	if err != nil {
		return 0, err
	}
	for _, err := range existing {
		if err != nil {
			return 0, err
		}
		return 0, errors.New("bucket: the bucket already holds records")
	}

	_, _, records, err := src.SyncLatest(ctx, "", nil)
	if err != nil {
		return 0, err
	}
	var n int
	var batch []*databroker.Record
	flush := func() error {
		_, err := dst.Put(ctx, batch)
		n += len(batch)
		batch = batch[:0]
		return err
	}
	for record, err := range records {
		if err != nil {
			return n, err
		}
		if batch = append(batch, record); len(batch) == 100 {
			if err := flush(); err != nil {
				return n, err
			}
		}
	}
	return n, flush()
}
