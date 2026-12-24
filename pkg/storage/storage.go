// Package storage provide generic interface to interact with storage backend.
package storage

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

// Errors
var (
	ErrNotFound             = status.Error(codes.NotFound, "record not found")
	ErrStreamDone           = errors.New("record stream done")
	ErrInvalidServerVersion = status.Error(codes.Aborted, "invalid server version")
	ErrInvalidRecordVersion = status.Error(codes.Aborted, "invalid record version")
)

// Backend is the interface required for a storage backend.
type Backend interface {
	// Close closes the backend.
	Close() error
	// Clean removes old data.
	Clean(ctx context.Context, options CleanOptions) error
	// Clear removes all records from the storage backend.
	Clear(ctx context.Context) error
	// Get is used to retrieve a record.
	Get(ctx context.Context, recordType, id string) (*databroker.Record, error)
	// GetCheckpoint gets the latest checkpoint.
	GetCheckpoint(ctx context.Context) (serverVersion, recordVersion uint64, err error)
	// GetOptions gets the options for a type.
	GetOptions(ctx context.Context, recordType string) (*databroker.Options, error)
	// Lease acquires a lease, or renews an existing one. If the lease is acquired true is returned.
	Lease(ctx context.Context, leaseName, leaseID string, ttl time.Duration, metadata *structpb.Struct) (bool, error)
	// ListLeases lists all the leases.
	ListLeases(ctx context.Context) ([]*databroker.Lease, error)
	// ListTypes lists all the known record types.
	ListTypes(ctx context.Context) ([]string, error)
	// Put is used to insert or update records.
	Put(ctx context.Context, records []*databroker.Record, opts ...PutOption) (serverVersion uint64, err error)
	// Patch is used to update specific fields of existing records.
	Patch(ctx context.Context, records []*databroker.Record, fields *fieldmaskpb.FieldMask) (serverVersion uint64, patchedRecords []*databroker.Record, err error)
	// SetCheckpoint sets the latest checkpoint.
	SetCheckpoint(ctx context.Context, serverVersion, recordVersion uint64) error
	// SetOptions sets the options for a type.
	SetOptions(ctx context.Context, recordType string, options *databroker.Options) error
	// Sync syncs record changes after the specified version.
	// Sync always sends a (control frame, error) pair in its record iterator as the first value.
	// The control frame consists of an opaque databroker record, which encodes no information.
	// This means any client usage should always process this pair as appropriate.
	// If wait is set to true the record iterator will continue to receive records until the
	// iterator or ctx is cancelled.
	Sync(ctx context.Context, recordType string, serverVersion, recordVersion uint64, wait bool) RecordIterator
	// SyncLatest syncs all the records.
	SyncLatest(ctx context.Context, recordType string, filter FilterExpression) (serverVersion, recordVersion uint64, seq RecordIterator, err error)
	// Versions returns versions from the storage backend.
	Versions(ctx context.Context) (serverVersion, earliestRecordVersion, latestRecordVersion uint64, err error)
}

// PutOptions are the options used for putting records.
type PutOptions struct {
	// IfMatchVersion makes the put conditional: each record's Version must equal
	// the version currently stored, or 0 for a record that does not exist yet.
	// If any record differs, nothing is written and Put fails with
	// databroker.ErrRecordVersionMismatch.
	IfMatchVersion bool
}

// A PutOption customizes Put.
type PutOption func(*PutOptions)

// WithIfMatchVersion makes a put conditional on each record's Version matching
// the version currently stored. See PutOptions.IfMatchVersion.
func WithIfMatchVersion() PutOption {
	return func(o *PutOptions) { o.IfMatchVersion = true }
}

// GetPutOptions applies opts to a default PutOptions.
func GetPutOptions(opts ...PutOption) PutOptions {
	var o PutOptions
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// CheckDistinctRecords returns databroker.ErrDuplicateRecord (wrapped) when
// records names the same (type, id) more than once. A conditional put is a set
// of independent version assertions, and two assertions on one record cannot
// both hold once either is written, so backends reject the batch up front.
func CheckDistinctRecords(records []*databroker.Record) error {
	seen := make(map[[2]string]struct{}, len(records))
	for _, record := range records {
		key := [2]string{record.GetType(), record.GetId()}
		if _, ok := seen[key]; ok {
			return fmt.Errorf("record (type=%s id=%s): %w", record.GetType(), record.GetId(), databroker.ErrDuplicateRecord)
		}
		seen[key] = struct{}{}
	}
	return nil
}

// CheckRecordVersion implements PutOptions.IfMatchVersion for one record:
// it returns databroker.ErrRecordVersionMismatch (wrapped) unless the record's
// Version equals current, the version stored by the backend (0 when absent).
func CheckRecordVersion(record *databroker.Record, current uint64) error {
	if record.GetVersion() == current {
		return nil
	}
	return NewRecordVersionMismatchError(record, current)
}

// NewRecordVersionMismatchError returns a databroker.ErrRecordVersionMismatch
// describing the version the record carried and the version that is stored.
func NewRecordVersionMismatchError(record *databroker.Record, current uint64) error {
	return fmt.Errorf("record (type=%s id=%s) version %d does not match stored version %d: %w",
		record.GetType(), record.GetId(), record.GetVersion(), current, databroker.ErrRecordVersionMismatch)
}

// CompareRecords orders records by type, then id.
func CompareRecords(a, b *databroker.Record) int {
	return cmp.Or(
		cmp.Compare(a.GetType(), b.GetType()),
		cmp.Compare(a.GetId(), b.GetId()),
	)
}

// CleanOptions are the options used for cleaning the storage backend.
type CleanOptions struct {
	RemoveRecordChangesBefore time.Time
	// RecordTTLs maps record type URLs to their configured TTL duration.
	// Records with modified_at older than now - TTL will be deleted.
	RecordTTLs map[string]time.Duration
}

// MatchAny searches any data with a query.
func MatchAny(a *anypb.Any, query string) bool {
	if a == nil {
		return false
	}

	msg, err := a.UnmarshalNew()
	if err != nil {
		// ignore invalid any types
		log.Error().Err(err).Msg("storage: invalid any type")
		return false
	}

	// search by query
	return matchProtoMessage(msg.ProtoReflect(), query)
}

func matchProtoMessage(msg protoreflect.Message, query string) bool {
	md := msg.Descriptor()
	fds := md.Fields()
	for i := 0; i < fds.Len(); i++ {
		fd := fds.Get(i)
		if !msg.Has(fd) {
			continue
		}
		if matchProtoValue(fd, msg.Get(fd), query) {
			return true
		}
	}
	return false
}

func matchProtoValue(fd protoreflect.FieldDescriptor, v protoreflect.Value, query string) bool {
	switch {
	case fd.IsList():
		return matchProtoListValue(fd, v.List(), query)
	case fd.IsMap():
		return matchProtoMapValue(fd, v.Map(), query)
	default:
		return matchProtoSingularValue(fd, v, query)
	}
}

func matchProtoSingularValue(fd protoreflect.FieldDescriptor, v protoreflect.Value, query string) bool {
	switch fd.Kind() {
	case protoreflect.MessageKind:
		return matchProtoMessage(v.Message(), query)
	case protoreflect.StringKind:
		return strings.Contains(strings.ToLower(v.String()), query)
	}
	return false
}

func matchProtoListValue(fd protoreflect.FieldDescriptor, l protoreflect.List, query string) bool {
	for i := 0; i < l.Len(); i++ {
		if matchProtoSingularValue(fd, l.Get(i), query) {
			return true
		}
	}
	return false
}

func matchProtoMapValue(fd protoreflect.FieldDescriptor, m protoreflect.Map, query string) bool {
	matches := false
	m.Range(func(_ protoreflect.MapKey, v protoreflect.Value) bool {
		matches = matches || matchProtoSingularValue(fd, v, query)
		return !matches
	})
	return matches
}

// IsNotFound returns true if the error is because a record was not found.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound) ||
		status.Code(err) == codes.NotFound ||
		connect.CodeOf(err) == connect.CodeNotFound
}
