package portal

import (
	"context"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/storage"
)

// NewFacts returns the facts CEL rules can use when the portal lists routes. It
// reads the records itself, because the user info page replaces a record it
// cannot read with an empty one.
func NewFacts(ctx context.Context, sessionID string) *engine.Facts {
	req := &engine.Request{Now: time.Now(), SessionID: sessionID}
	return engine.NewFacts(ctx, req, func(ctx context.Context, recordType, id string) (proto.Message, error) {
		record, err := storage.GetDataBrokerRecord(ctx, recordType, id, 0)
		if storage.IsNotFound(err) {
			return nil, engine.ErrNotFound
		} else if err != nil {
			return nil, err
		}
		return record.GetData().UnmarshalNew()
	})
}
