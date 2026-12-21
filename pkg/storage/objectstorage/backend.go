package objectstorage

import (
	"context"
	"time"

	oteltrace "go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/storage"
)

type backend struct {
	tracerProvider oteltrace.TracerProvider
	dsn            string
}

func New(tracerProvider oteltrace.TracerProvider, dsn string) storage.Backend {
	return &backend{
		tracerProvider: tracerProvider,
		dsn:            dsn,
	}
}

// Close closes the backend.
func (b *backend) Close() error {
	panic("not implemented")
}

// Clean removes old data.
func (b *backend) Clean(ctx context.Context, options storage.CleanOptions) error {
	panic("not implemented")
}

// Clear removes all records from the storage backend.
func (b *backend) Clear(ctx context.Context) error {
	panic("not implemented")
}

// Get is used to retrieve a record.
func (b *backend) Get(ctx context.Context, recordType, id string) (*databrokerpb.Record, error) {
	panic("not implemented")
}

// GetCheckpoint gets the latest checkpoint.
func (b *backend) GetCheckpoint(ctx context.Context) (serverVersion, recordVersion uint64, err error) {
	panic("not implemented")
}

// GetOptions gets the options for a type.
func (b *backend) GetOptions(ctx context.Context, recordType string) (*databrokerpb.Options, error) {
	panic("not implemented")
}

// Lease acquires a lease, or renews an existing one. If the lease is acquired true is returned.
func (b *backend) Lease(ctx context.Context, leaseName, leaseID string, ttl time.Duration, metadata *structpb.Struct) (bool, error) {
	panic("not implemented")
}

// ListLeases lists all the leases.
func (b *backend) ListLeases(ctx context.Context) ([]*databrokerpb.Lease, error) {
	panic("not implemented")
}

// ListTypes lists all the known record types.
func (b *backend) ListTypes(ctx context.Context) ([]string, error) {
	panic("not implemented")
}

// Put is used to insert or update records.
func (b *backend) Put(ctx context.Context, records []*databrokerpb.Record, opts ...storage.PutOption) (serverVersion uint64, err error) {
	panic("not implemented")
}

// Patch is used to update specific fields of existing records.
func (b *backend) Patch(ctx context.Context, records []*databrokerpb.Record, fields *fieldmaskpb.FieldMask) (serverVersion uint64, patchedRecords []*databroker.Record, err error) {
	panic("not implemented")
}

// SetCheckpoint sets the latest checkpoint.
func (b *backend) SetCheckpoint(ctx context.Context, serverVersion, recordVersion uint64) error {
	panic("not implemented")
}

// SetOptions sets the options for a type.
func (b *backend) SetOptions(ctx context.Context, recordType string, options *databrokerpb.Options) error {
	panic("not implemented")
}

// Sync syncs record changes after the specified version.
// Sync always sends a (control frame, error) pair in its record iterator as the first value.
// The control frame consists of an opaque databroker record, which encodes no information.
// This means any client usage should always process this pair as appropriate.
// If wait is set to true the record iterator will continue to receive records until the
// iterator or ctx is cancelled.
func (b *backend) Sync(ctx context.Context, recordType string, serverVersion, recordVersion uint64, wait bool) storage.RecordIterator {
	panic("not implemented")
}

// SyncLatest syncs all the records.
func (b *backend) SyncLatest(ctx context.Context, recordType string, filter storage.FilterExpression) (serverVersion, recordVersion uint64, seq storage.RecordIterator, err error) {
	panic("not implemented")
}

// Versions returns versions from the storage backend.
func (b *backend) Versions(ctx context.Context) (serverVersion, earliestRecordVersion, latestRecordVersion uint64, err error) {
	panic("not implemented")
}
