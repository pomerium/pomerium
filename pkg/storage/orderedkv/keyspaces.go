package orderedkv

import (
	"bytes"
	"fmt"
	"iter"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	registrypb "github.com/pomerium/pomerium/pkg/grpc/registry"
)

// we are using a flat, ordered key-value database
// so we break up keys into various keyspaces

const (
	prefixUnusedKeySpace = iota
	prefixLeaseKeySpace
	prefixMetadataKeySpace
	prefixOptionsKeySpace
	prefixRecordChangeKeySpace
	prefixRecordChangeIndexByTypeKeySpace
	prefixRecordKeySpace
	prefixRecordIndexByTypeVersionKeySpace
	prefixRegistryServiceKeySpace
	prefixIndexableFieldsKeySpace
)

// indexable fields key space
//
//	keys: prefix-reference-graph | {record-type as bytes} | 0x00 | {from-field as bytes} | 0x00 | {from-value as bytes} | 0x00 | {record_id as bytes}
//	values : {null}
//
// this keyspace maintains an "indices" for mapping record field values onto their record
// id for quick lookup.
// it's up to the caller of this keyspace to maintain indices that make sense.
type indexableFieldsKeySpaceType struct{}

var indexableFieldsKeySpace indexableFieldsKeySpaceType

type index struct {
	recordType string
	field      string
	fieldValue string
	recordID   string
}

type getByIndex struct {
	recordType string
	field      string
	fieldValue string
}

func (ks indexableFieldsKeySpaceType) bounds(idx getByIndex) ([]byte, []byte) {
	prefix := ks.encodeIndex(idx)
	return prefix, prefixToUpperBound(prefix)
}

func (ks indexableFieldsKeySpaceType) decodeKey(data []byte) (idx index, err error) {
	fs, err := decodeJoinedKey(data, prefixIndexableFieldsKeySpace, 4)
	if err != nil {
		return index{}, err
	}
	return index{
		recordType: string(fs[0]),
		field:      string(fs[1]),
		fieldValue: string(fs[2]),
		recordID:   string(fs[3]),
	}, nil
}

func (ks indexableFieldsKeySpaceType) delete(w Writer, idx index) error {
	return w.Delete(ks.encodeKey(idx))
}

func (ks indexableFieldsKeySpaceType) deleteAll(w Writer) error {
	return deletePrefix(w, []byte{prefixIndexableFieldsKeySpace})
}

func (ks indexableFieldsKeySpaceType) deleteByIndex(w Writer, recordType string, field string) error {
	start, end := ks.fieldBounds(recordType, field)
	return w.DeleteRange(start, end)
}

func (ks indexableFieldsKeySpaceType) encodeIndex(idx getByIndex) []byte {
	return encodeJoinedKey(
		prefixIndexableFieldsKeySpace,
		[]byte(idx.recordType),
		[]byte(idx.field),
		[]byte(idx.fieldValue),
		[]byte{},
	)
}

func (ks indexableFieldsKeySpaceType) encodeKey(idx index) []byte {
	return encodeJoinedKey(
		prefixIndexableFieldsKeySpace,
		[]byte(idx.recordType),
		[]byte(idx.field),
		[]byte(idx.fieldValue),
		[]byte(idx.recordID),
	)
}

func (ks indexableFieldsKeySpaceType) fieldBounds(recordType string, field string) ([]byte, []byte) {
	prefix := encodeJoinedKey(prefixIndexableFieldsKeySpace, []byte(recordType), []byte(field))
	return prefix, prefixToUpperBound(prefix)
}

func (ks indexableFieldsKeySpaceType) iterateIDs(r Reader, idx getByIndex) iter.Seq2[string, error] {
	return convert(r.Iterate(ks.bounds(idx)),
		func(kv [2][]byte) (string, bool, error) {
			v, err := ks.decodeKey(kv[0])
			if err != nil {
				return "", false, err
			}
			return v.recordID, true, nil
		})
}

func (ks indexableFieldsKeySpaceType) set(w Writer, idx index) error {
	return w.Set(ks.encodeKey(idx), []byte{})
}

// lease:
//   keys: prefix-lease | {leaseName as bytes}
//   values: {leaseID as bytes} | 0x00 | {expiresAt as timestamp} | {metadata as proto}

type leaseKeySpaceType struct{}

var leaseKeySpace leaseKeySpaceType

func (ks leaseKeySpaceType) bounds() (lowerBound, upperBound []byte) {
	prefix := encodeSimpleKey(prefixLeaseKeySpace, nil)
	return prefix, prefixToUpperBound(prefix)
}

func (ks leaseKeySpaceType) decodeKey(data []byte) (leaseName string, err error) {
	if !bytes.HasPrefix(data, []byte{prefixLeaseKeySpace}) {
		return "", fmt.Errorf("invalid key, expected lease prefix")
	}
	data = data[1:]

	return string(data), nil
}

func (ks leaseKeySpaceType) encodeKey(leaseName string) []byte {
	return encodeSimpleKey(prefixLeaseKeySpace, []byte(leaseName))
}

func (ks leaseKeySpaceType) encodeValue(leaseID string, expiresAt time.Time, metadata *structpb.Struct) []byte {
	return encodeLeaseValue(leaseValue{id: leaseID, expiresAt: expiresAt, metadata: metadata})
}

func (ks leaseKeySpaceType) get(r Reader, leaseName string) (lease *databrokerpb.Lease, err error) {
	value, err := get(r, ks.encodeKey(leaseName), decodeLeaseValue)
	if err != nil {
		return nil, err
	}
	return &databrokerpb.Lease{
		Name:      leaseName,
		Id:        value.id,
		ExpiresAt: timestamppb.New(value.expiresAt),
		Metadata:  value.metadata,
	}, nil
}

func (ks leaseKeySpaceType) iterate(r Reader) iter.Seq2[*databrokerpb.Lease, error] {
	return convert(r.Iterate(ks.bounds()),
		func(kv [2][]byte) (lease *databrokerpb.Lease, ok bool, err error) {
			lease = new(databrokerpb.Lease)

			lease.Name, err = ks.decodeKey(kv[0])
			if err != nil {
				return nil, false, err
			}

			value, err := decodeLeaseValue(kv[1])
			if err != nil {
				return nil, false, err
			}
			lease.ExpiresAt = timestamppb.New(value.expiresAt)
			lease.Id = value.id
			lease.Metadata = value.metadata

			return lease, true, nil
		})
}

func (ks leaseKeySpaceType) set(w Writer, leaseName, leaseID string, expiresAt time.Time, metadata *structpb.Struct) error {
	return w.Set(ks.encodeKey(leaseName), ks.encodeValue(leaseID, expiresAt, metadata))
}

// metadata:
//   serverVersion:
//     key: prefix-metadata | 0x01
//     value: {serverVersion as uint64}
//   migration:
//     key: prefix-metadata | 0x02
//     value: {migration as uint64}
//   checkpointServerVersion:
//     key: prefix-metadata | 0x03
//     value: {checkpointServerVersion as uint64}
//   checkpointRecordVersion:
//     key: prefix-metadata | 0x04
//     value: {checkpointRecordVersion as uint64}

type metadataKeySpaceType struct{}

var metadataKeySpace metadataKeySpaceType

func (ks metadataKeySpaceType) encodeServerVersionKey() []byte {
	return encodeSimpleKey(prefixMetadataKeySpace, []byte{0x01})
}

func (ks metadataKeySpaceType) encodeMigrationKey() []byte {
	return encodeSimpleKey(prefixMetadataKeySpace, []byte{0x02})
}

func (ks metadataKeySpaceType) encodeCheckpointServerVersionKey() []byte {
	return encodeSimpleKey(prefixMetadataKeySpace, []byte{0x03})
}

func (ks metadataKeySpaceType) encodeCheckpointRecordVersionKey() []byte {
	return encodeSimpleKey(prefixMetadataKeySpace, []byte{0x04})
}

func (ks metadataKeySpaceType) getServerVersion(r Reader) (uint64, error) {
	return get(r, ks.encodeServerVersionKey(), decodeUint64)
}

func (ks metadataKeySpaceType) getMigration(r Reader) (uint64, error) {
	return get(r, ks.encodeMigrationKey(), decodeUint64)
}

func (ks metadataKeySpaceType) getCheckpointServerVersion(r Reader) (uint64, error) {
	return get(r, ks.encodeCheckpointServerVersionKey(), decodeUint64)
}

func (ks metadataKeySpaceType) getCheckpointRecordVersion(r Reader) (uint64, error) {
	return get(r, ks.encodeCheckpointRecordVersionKey(), decodeUint64)
}

func (ks metadataKeySpaceType) setServerVersion(w Writer, serverVersion uint64) error {
	return w.Set(ks.encodeServerVersionKey(), encodeUint64(serverVersion))
}

func (ks metadataKeySpaceType) setMigration(w Writer, migration uint64) error {
	return w.Set(ks.encodeMigrationKey(), encodeUint64(migration))
}

func (ks metadataKeySpaceType) setCheckpointServerVersion(w Writer, checkpointServerVersion uint64) error {
	return w.Set(ks.encodeCheckpointServerVersionKey(), encodeUint64(checkpointServerVersion))
}

func (ks metadataKeySpaceType) setCheckpointRecordVersion(w Writer, checkpointRecordVersion uint64) error {
	return w.Set(ks.encodeCheckpointRecordVersionKey(), encodeUint64(checkpointRecordVersion))
}

// options:
//   keys: prefix-options | {recordType as bytes}
//   values: {options as proto}

type optionsKeySpaceType struct{}

var optionsKeySpace optionsKeySpaceType

func (ks optionsKeySpaceType) bounds() (lowerBound, upperBound []byte) {
	prefix := []byte{prefixOptionsKeySpace}
	return prefix, prefixToUpperBound(prefix)
}

func (ks optionsKeySpaceType) decodeKey(data []byte) (string, error) {
	if !bytes.HasPrefix(data, []byte{prefixOptionsKeySpace}) {
		return "", fmt.Errorf("invalid key, expected options prefix")
	}
	data = data[1:]

	return string(data), nil
}

func (ks optionsKeySpaceType) decodeValue(data []byte) (*databrokerpb.Options, error) {
	return decodeProto[databrokerpb.Options](data)
}

func (ks optionsKeySpaceType) delete(w Writer, recordType string) error {
	return w.Delete(ks.encodeKey(recordType))
}

func (optionsKeySpaceType) deleteAll(w Writer) error {
	return deletePrefix(w, []byte{prefixOptionsKeySpace})
}

func (ks optionsKeySpaceType) encodeKey(recordType string) []byte {
	return encodeSimpleKey(prefixOptionsKeySpace, []byte(recordType))
}

func (ks optionsKeySpaceType) encodeValue(options *databrokerpb.Options) []byte {
	return encodeProto(options)
}

func (ks optionsKeySpaceType) iterate(r Reader) iter.Seq2[optionsNode, error] {
	return convert(r.Iterate(ks.bounds()),
		func(kv [2][]byte) (node optionsNode, ok bool, err error) {
			node.recordType, err = ks.decodeKey(kv[0])
			if err != nil {
				return node, false, err
			}
			node.options, err = ks.decodeValue(kv[1])
			if err != nil {
				return node, false, err
			}
			return node, true, nil
		})
}

func (ks optionsKeySpaceType) set(w Writer, recordType string, options *databrokerpb.Options) error {
	return w.Set(ks.encodeKey(recordType), ks.encodeValue(options))
}

// record:
//   keys: prefix-record | {recordType as bytes} | 0x00 | {recordID as bytes}
//   values: {record as proto}

type recordKeySpaceType struct{}

var recordKeySpace recordKeySpaceType

func (ks recordKeySpaceType) bounds() (lowerBound, upperBound []byte) {
	prefix := encodeSimpleKey(prefixRecordKeySpace, nil)
	return prefix, prefixToUpperBound(prefix)
}

func (ks recordKeySpaceType) boundsForRecordType(recordType string) (lowerBound, upperBound []byte) {
	prefix := encodeJoinedKey(prefixRecordKeySpace, []byte(recordType), []byte{})
	return prefix, prefixToUpperBound(prefix)
}

func (ks recordKeySpaceType) decodeKey(data []byte) (recordType, recordID string, err error) {
	segments, err := decodeJoinedKey(data, prefixRecordKeySpace, 2)
	if err != nil {
		return "", "", err
	}

	return string(segments[0]), string(segments[1]), nil
}

func (ks recordKeySpaceType) decodeValue(data []byte) (*databrokerpb.Record, error) {
	return decodeProto[databrokerpb.Record](data)
}

func (ks recordKeySpaceType) delete(w Writer, recordType, recordID string) error {
	return w.Delete(ks.encodeKey(recordType, recordID))
}

func (recordKeySpaceType) deleteAll(w Writer) error {
	return deletePrefix(w, []byte{prefixRecordKeySpace})
}

func (ks recordKeySpaceType) encodeKey(recordType, recordID string) []byte {
	return encodeJoinedKey(prefixRecordKeySpace, []byte(recordType), []byte(recordID))
}

func (ks recordKeySpaceType) encodeValue(record *databrokerpb.Record) []byte {
	return encodeProto(record)
}

func (ks recordKeySpaceType) get(r Reader, recordType, recordID string) (*databrokerpb.Record, error) {
	return get(r, ks.encodeKey(recordType, recordID), ks.decodeValue)
}

func (ks recordKeySpaceType) iterate(r Reader, recordType string) iter.Seq2[*databrokerpb.Record, error] {
	return convert(r.Iterate(ks.boundsForRecordType(recordType)),
		func(kv [2][]byte) (*databrokerpb.Record, bool, error) {
			record, err := ks.decodeValue(kv[1])
			if err != nil {
				// ignore invalid records
				return nil, false, nil
			}
			return record, true, nil
		})
}

func (ks recordKeySpaceType) iterateAll(r Reader) iter.Seq2[*databrokerpb.Record, error] {
	return convert(r.Iterate(ks.bounds()),
		func(kv [2][]byte) (*databrokerpb.Record, bool, error) {
			record, err := ks.decodeValue(kv[1])
			if err != nil {
				// ignore invalid records
				return nil, false, nil
			}
			return record, true, nil
		})
}

func (ks recordKeySpaceType) iterateTypes(r Reader) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		var previousRecordType string
		for kv, err := range r.Iterate(ks.bounds()) {
			if err != nil {
				yield("", err)
				return
			}

			recordType, _, err := ks.decodeKey(kv[0])
			if err != nil {
				// skip invalid keys
				continue
			}

			if previousRecordType != "" && recordType == previousRecordType {
				// skip until the record type changes
				continue
			}
			previousRecordType = recordType

			if !yield(recordType, nil) {
				return
			}
		}
	}
}

func (ks recordKeySpaceType) set(w Writer, record *databrokerpb.Record) error {
	return w.Set(ks.encodeKey(record.GetType(), record.GetId()), ks.encodeValue(record))
}

// record-index-by-type-version:
//   keys: prefix-record-index-by-type-version | {recordType as bytes} | 0x00 | {version as uint64}
//   values: {recordID as bytes}

type recordIndexByTypeVersionKeySpaceType struct{}

var recordIndexByTypeVersionKeySpace recordIndexByTypeVersionKeySpaceType

func (ks recordIndexByTypeVersionKeySpaceType) bounds(recordType string) ([]byte, []byte) {
	prefix := encodeJoinedKey(prefixRecordIndexByTypeVersionKeySpace, []byte(recordType), []byte{})
	return prefix, prefixToUpperBound(prefix)
}

func (ks recordIndexByTypeVersionKeySpaceType) decodeValue(data []byte) string {
	return string(data)
}

func (ks recordIndexByTypeVersionKeySpaceType) encodeKey(recordType string, version uint64) []byte {
	return encodeJoinedKey(prefixRecordIndexByTypeVersionKeySpace,
		[]byte(recordType),
		encodeUint64(version))
}

func (ks recordIndexByTypeVersionKeySpaceType) encodeValue(recordID string) []byte {
	return []byte(recordID)
}

func (ks recordIndexByTypeVersionKeySpaceType) delete(w Writer, recordType string, version uint64) error {
	return w.Delete(ks.encodeKey(recordType, version))
}

func (recordIndexByTypeVersionKeySpaceType) deleteAll(w Writer) error {
	return deletePrefix(w, []byte{prefixRecordIndexByTypeVersionKeySpace})
}

func (ks recordIndexByTypeVersionKeySpaceType) iterateIDsReversed(r Reader, recordType string) iter.Seq2[string, error] {
	return convert(r.IterateReversed(ks.bounds(recordType)),
		func(kv [2][]byte) (string, bool, error) {
			return ks.decodeValue(kv[1]), true, nil
		})
}

func (ks recordIndexByTypeVersionKeySpaceType) set(w Writer, recordType, recordID string, version uint64) error {
	return w.Set(ks.encodeKey(recordType, version), ks.encodeValue(recordID))
}

// record-change:
//	keys: prefix-record-change | {version as uint64}
//	values: {record as proto}

type recordChangeKeySpaceType struct{}

var recordChangeKeySpace recordChangeKeySpaceType

func (ks recordChangeKeySpaceType) bounds(afterRecordVersion uint64) (lowerBound, upperBound []byte) {
	return encodeSimpleKey(prefixRecordChangeKeySpace, encodeUint64(afterRecordVersion+1)),
		prefixToUpperBound(encodeSimpleKey(prefixRecordChangeKeySpace, nil))
}

func (ks recordChangeKeySpaceType) decodeValue(data []byte) (*databrokerpb.Record, error) {
	return decodeProto[databrokerpb.Record](data)
}

func (ks recordChangeKeySpaceType) delete(w Writer, version uint64) error {
	return w.Delete(ks.encodeKey(version))
}

func (recordChangeKeySpaceType) deleteAll(w Writer) error {
	return deletePrefix(w, []byte{prefixRecordChangeKeySpace})
}

func (ks recordChangeKeySpaceType) encodeKey(version uint64) []byte {
	return encodeSimpleKey(prefixRecordChangeKeySpace, encodeUint64(version))
}

func (ks recordChangeKeySpaceType) encodeValue(record *databrokerpb.Record) []byte {
	return encodeProto(record)
}

func (ks recordChangeKeySpaceType) get(r Reader, version uint64) (*databrokerpb.Record, error) {
	return get(r, ks.encodeKey(version), ks.decodeValue)
}

func (ks recordChangeKeySpaceType) getFirstVersion(r Reader) (uint64, error) {
	for kv, err := range r.Iterate(ks.bounds(0)) {
		if err != nil {
			return 0, err
		}

		record, err := ks.decodeValue(kv[1])
		if err != nil {
			return 0, err
		}

		return record.GetVersion(), nil
	}
	return 0, nil
}

func (ks recordChangeKeySpaceType) getLastVersion(r Reader) (uint64, error) {
	for kv, err := range r.IterateReversed(ks.bounds(0)) {
		if err != nil {
			return 0, err
		}

		record, err := ks.decodeValue(kv[1])
		if err != nil {
			return 0, err
		}

		return record.GetVersion(), nil
	}
	return 0, nil
}

func (ks recordChangeKeySpaceType) iterate(r Reader, afterRecordVersion uint64) iter.Seq2[*databrokerpb.Record, error] {
	return convert(r.Iterate(ks.bounds(afterRecordVersion)),
		func(kv [2][]byte) (*databrokerpb.Record, bool, error) {
			record, err := ks.decodeValue(kv[1])
			if err != nil {
				// ignore invalid records
				return nil, false, nil
			}
			return record, true, nil
		})
}

func (ks recordChangeKeySpaceType) set(w Writer, record *databrokerpb.Record) error {
	return w.Set(ks.encodeKey(record.GetVersion()), ks.encodeValue(record))
}

// record-change-index-by-type:
//	keys: prefix-record-change-index-by-type | {recordType as bytes} | 0x00 | {version as uint64}
//	values: 0x00

type recordChangeIndexByTypeKeySpaceType struct{}

var recordChangeIndexByTypeKeySpace recordChangeIndexByTypeKeySpaceType

func (ks recordChangeIndexByTypeKeySpaceType) bounds(recordType string, afterRecordVersion uint64) ([]byte, []byte) {
	return encodeJoinedKey(prefixRecordChangeIndexByTypeKeySpace, []byte(recordType), encodeUint64(afterRecordVersion+1)),
		prefixToUpperBound(encodeJoinedKey(prefixRecordChangeIndexByTypeKeySpace, []byte(recordType), []byte{}))
}

func (ks recordChangeIndexByTypeKeySpaceType) decodeKey(data []byte) (recordType string, version uint64, err error) {
	segments, err := decodeJoinedKey(data, prefixRecordChangeIndexByTypeKeySpace, 2)
	if err != nil {
		return "", 0, err
	}

	recordType = string(segments[0])
	version, err = decodeUint64(segments[1])
	if err != nil {
		return "", 0, err
	}

	return recordType, version, nil
}

func (ks recordChangeIndexByTypeKeySpaceType) encodeKey(recordType string, version uint64) []byte {
	return encodeJoinedKey(prefixRecordChangeIndexByTypeKeySpace,
		[]byte(recordType),
		encodeUint64(version))
}

func (ks recordChangeIndexByTypeKeySpaceType) delete(w Writer, recordType string, version uint64) error {
	return w.Delete(ks.encodeKey(recordType, version))
}

func (recordChangeIndexByTypeKeySpaceType) deleteAll(w Writer) error {
	return deletePrefix(w, []byte{prefixRecordChangeIndexByTypeKeySpace})
}

func (ks recordChangeIndexByTypeKeySpaceType) iterate(r Reader, recordType string, afterRecordVersion uint64) iter.Seq2[*databrokerpb.Record, error] {
	return convert(r.Iterate(ks.bounds(recordType, afterRecordVersion)),
		func(kv [2][]byte) (*databrokerpb.Record, bool, error) {
			_, version, err := ks.decodeKey(kv[0])
			if err != nil {
				// ignore invalid
				return nil, false, nil
			}

			record, err := recordChangeKeySpace.get(r, version)
			if err != nil {
				// ignore invalid
				return nil, false, nil
			}

			return record, true, nil
		})
}

func (ks recordChangeIndexByTypeKeySpaceType) set(w Writer, recordType string, version uint64) error {
	return w.Set(ks.encodeKey(recordType, version), []byte{0x00})
}

// registry-service:
//	keys: prefix-registry-service | {kind as uint64} | 0x00 | {endpoint as bytes}
//	values: {expiresAt as timestamp}

type registryServiceKeySpaceType struct{}

var registryServiceKeySpace registryServiceKeySpaceType

func (ks registryServiceKeySpaceType) bounds() (lowerBound []byte, upperBound []byte) {
	prefix := []byte{prefixRegistryServiceKeySpace}
	return prefix, prefixToUpperBound(prefix)
}

func (ks registryServiceKeySpaceType) decodeKey(data []byte) (kind registrypb.ServiceKind, endpoint string, err error) {
	if !bytes.HasPrefix(data, []byte{prefixRegistryServiceKeySpace}) {
		return 0, "", fmt.Errorf("invalid key, missing registry service prefix")
	}
	data = data[1:]
	if len(data) < 1 {
		return 0, "", fmt.Errorf("invalid key, expected kind")
	}
	kind = registrypb.ServiceKind(data[0])

	data = data[1:]
	endpoint = string(data)
	return kind, endpoint, nil
}

func (ks registryServiceKeySpaceType) decodeValue(data []byte) (time.Time, error) {
	return decodeTimestamp(data)
}

func (ks registryServiceKeySpaceType) encodeKey(kind registrypb.ServiceKind, endpoint string) []byte {
	return encodeSimpleKey(prefixRegistryServiceKeySpace, append([]byte{byte(kind)}, endpoint...))
}

func (ks registryServiceKeySpaceType) encodeValue(expiresAt time.Time) []byte {
	return encodeTimestamp(expiresAt)
}

func (ks registryServiceKeySpaceType) delete(w Writer, kind registrypb.ServiceKind, endpoint string) error {
	return w.Delete(ks.encodeKey(kind, endpoint))
}

func (ks registryServiceKeySpaceType) iterate(r Reader) iter.Seq2[registryServiceNode, error] {
	return convert(r.Iterate(ks.bounds()),
		func(kv [2][]byte) (node registryServiceNode, ok bool, err error) {
			node.kind, node.endpoint, err = ks.decodeKey(kv[0])
			if err != nil {
				return node, false, err
			}
			node.expiresAt, err = ks.decodeValue(kv[1])
			if err != nil {
				return node, false, err
			}
			return node, true, nil
		})
}

func (ks registryServiceKeySpaceType) set(w Writer, node registryServiceNode) error {
	return w.Set(ks.encodeKey(node.kind, node.endpoint), ks.encodeValue(node.expiresAt))
}
