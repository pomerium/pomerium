// Package postgres contains an implementation of the storage.Backend backed by postgres.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/registry"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

const (
	recordBatchSize   = 64
	watchPollInterval = 30 * time.Second
)

var (
	schemaName              = "pomerium"
	migrationInfoTableName  = "migration_info"
	recordsTableName        = "records"
	recordChangesTableName  = "record_changes"
	recordChangeNotifyName  = "pomerium_record_change"
	recordOptionsTableName  = "record_options"
	leasesTableName         = "leases"
	serviceChangeNotifyName = "pomerium_service_change"
	servicesTableName       = "services"
	checkpointsTableName    = "checkpoints"
)

type querier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (commandTag pgconn.CommandTag, err error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func clearRecords(ctx context.Context, q querier, newServerVersion uint64) error {
	_, err := q.Exec(ctx, `DELETE FROM `+schemaName+`.`+recordChangesTableName)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `DELETE FROM `+schemaName+`.`+recordsTableName)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `DELETE FROM `+schemaName+`.`+recordOptionsTableName)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `
		UPDATE `+schemaName+`.`+migrationInfoTableName+`
		SET server_version = $1
	`, newServerVersion)
	if err != nil {
		return err
	}

	_, err = q.Exec(ctx, `
		UPDATE `+schemaName+`.`+checkpointsTableName+`
		SET server_version = 0, record_version = 0
	`)
	if err != nil {
		return err
	}

	return nil
}

func deleteChangesBefore(ctx context.Context, p *pgxpool.Pool, cutoff time.Time) error {
	return withReadWriteTransactionForRecordChanges(ctx, p, func(tx readWriteTransactionForRecordChanges) error {
		// we always want to keep at least one row in the changes table,
		// so the change with the latest version is never deleted
		_, err := tx.Exec(ctx, `
			DELETE FROM `+schemaName+`.`+recordChangesTableName+`
			WHERE modified_at<$1
				AND version<(SELECT MAX(version) FROM `+schemaName+`.`+recordChangesTableName+`)
		`, cutoff)
		return err
	})
}

func deleteExpiredServices(ctx context.Context, q querier, cutoff time.Time) (rowCount int64, err error) {
	cmd, err := q.Exec(ctx, `
		WITH t1 AS (
			SELECT kind, endpoint
			FROM `+schemaName+`.`+servicesTableName+`
			WHERE expires_at<$1
			FOR UPDATE SKIP LOCKED
		)
		DELETE FROM `+schemaName+`.`+servicesTableName+` t2
		USING t1
		WHERE t1.kind=t2.kind
		  AND t1.endpoint=t2.endpoint
	`, cutoff)
	if err != nil {
		return 0, err
	}
	return cmd.RowsAffected(), nil
}

func deleteExpiredRecords(ctx context.Context, p *pgxpool.Pool, recordType string, cutoff time.Time) (deleted int64, err error) {
	err = withReadWriteTransactionForRecordChanges(ctx, p, func(tx readWriteTransactionForRecordChanges) error {
		cmd, err := tx.Exec(ctx, `
			WITH expired AS (
				SELECT type, id
				FROM `+schemaName+`.`+recordsTableName+`
				WHERE type = $1 AND modified_at < $2
				FOR UPDATE SKIP LOCKED
			),
			tombstones AS (
				INSERT INTO `+schemaName+`.`+recordChangesTableName+` (type, id, data, modified_at, deleted_at)
				SELECT type, id, NULL, NOW(), NOW()
				FROM expired
			)
			DELETE FROM `+schemaName+`.`+recordsTableName+` t
			USING expired
			WHERE t.type = expired.type AND t.id = expired.id
		`, recordType, cutoff)
		if err != nil {
			return err
		}
		deleted = cmd.RowsAffected()
		return nil
	})
	return deleted, err
}

func enforceOptions(ctx context.Context, q querier, recordType string, options *databroker.Options) error {
	if options == nil || options.Capacity == nil {
		return nil
	}

	_, err := q.Exec(ctx, `
		DELETE FROM `+schemaName+`.`+recordsTableName+`
		WHERE type=$1
		  AND id NOT IN (
			SELECT id
			FROM `+schemaName+`.`+recordsTableName+`
			WHERE type=$1
			ORDER BY version DESC
			LIMIT $2
		)
	`, recordType, options.GetCapacity())
	return err
}

func getRecordVersionRange(ctx context.Context, q querier) (earliestRecordVersion, latestRecordVersion uint64, err error) {
	err = q.QueryRow(ctx, `
		SELECT COALESCE(MIN(version), 0), COALESCE(MAX(version), 0)
		FROM `+schemaName+`.`+recordChangesTableName+`
	`).Scan(&earliestRecordVersion, &latestRecordVersion)
	return earliestRecordVersion, latestRecordVersion, err
}

func getCheckpoint(ctx context.Context, q querier) (serverVersion, recordVersion uint64, err error) {
	var sv, rv pgtype.Numeric
	err = q.QueryRow(ctx, `
		SELECT server_version, record_version
		FROM `+schemaName+`.`+checkpointsTableName+`
	`).Scan(&sv, &rv)
	return sv.Int.Uint64(), rv.Int.Uint64(), err
}

func getOptions(ctx context.Context, q querier, recordType string) (*databroker.Options, error) {
	var capacity pgtype.Int8
	var fields pgtype.Array[string]
	var ttlNanos pgtype.Int8
	err := q.QueryRow(ctx, `
		SELECT capacity, fields, ttl
		FROM `+schemaName+`.`+recordOptionsTableName+`
		WHERE type=$1
	`, recordType).Scan(&capacity, &fields, &ttlNanos)
	if isNotFound(err) {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	if err != nil {
		return nil, err
	}
	options := new(databroker.Options)
	if capacity.Valid {
		options.Capacity = new(uint64(capacity.Int64))
	}
	if fields.Valid {
		options.IndexableFields = fields.Elements
	}
	if ttlNanos.Valid {
		options.Ttl = durationpb.New(time.Duration(ttlNanos.Int64))
	}
	return options, nil
}

type lockMode string

const (
	lockModeNone   lockMode = ""
	lockModeUpdate lockMode = "FOR UPDATE"
)

func getRecord(
	ctx context.Context, q querier, recordType, recordID string, lockMode lockMode,
) (*databroker.Record, error) {
	var version uint64
	var data []byte
	var modifiedAt pgtype.Timestamptz
	err := q.QueryRow(ctx, `
		SELECT version, data, modified_at
		  FROM `+schemaName+`.`+recordsTableName+`
		 WHERE type=$1 AND id=$2 `+string(lockMode),
		recordType, recordID).Scan(&version, &data, &modifiedAt)
	if isNotFound(err) {
		return nil, storage.ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("postgres: failed to execute query: %w", err)
	}

	a, err := protoutil.UnmarshalAnyJSON(data)
	if isUnknownType(err) {
		return nil, storage.ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("postgres: failed to unmarshal data: %w", err)
	}

	return &databroker.Record{
		Version:    version,
		Type:       recordType,
		Id:         recordID,
		Data:       a,
		ModifiedAt: timestamppbFromTimestamptz(modifiedAt),
	}, nil
}

func listChangedRecordsAfter(ctx context.Context, q querier, recordType string, lastRecordVersion uint64) ([]*databroker.Record, error) {
	args := []any{lastRecordVersion, recordBatchSize}
	query := `
		SELECT type, id, version, data, modified_at, deleted_at
		FROM ` + schemaName + `.` + recordChangesTableName + `
		WHERE version>$1
	`
	if recordType != "" {
		args = append(args, recordType)
		query += ` AND type=$3`
	}
	query += `
		ORDER BY version
		LIMIT $2
	`
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: failed to execute query: %w", err)
	}
	return pgx.CollectRows(rows, collectRecord)
}

func listLatestRecordsAfter(ctx context.Context, q querier, expr storage.FilterExpression, lastRecordType, lastRecordID string) ([]*databroker.Record, error) {
	args := []any{lastRecordType, lastRecordID, recordBatchSize}
	query := `
		SELECT type, id, version, data, modified_at, NULL::timestamptz
		FROM ` + schemaName + `.` + recordsTableName + `
		WHERE ((type>$1) OR (type=$1 AND id>$2))
	`
	if expr != nil {
		query += "AND "
		err := addFilterExpressionToQuery(&query, &args, expr)
		if err != nil {
			return nil, fmt.Errorf("postgres: failed to add filter to query: %w", err)
		}
	}
	query += `
		ORDER BY type, id
		LIMIT $3
	`
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: failed to execute query: %w", err)
	}
	return pgx.CollectRows(rows, collectRecord)
}

func listLeases(ctx context.Context, q querier) ([]*databroker.Lease, error) {
	var leases []*databroker.Lease

	query := `
		SELECT name, id, expires_at, metadata
		FROM ` + schemaName + `.` + leasesTableName + `
		ORDER BY name ASC
	`
	rows, err := q.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("postgres: failed to execute query: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var name, id string
		var expiresAt pgtype.Timestamptz
		var metadataJSON []byte
		err = rows.Scan(&name, &id, &expiresAt, &metadataJSON)
		if err != nil {
			return nil, fmt.Errorf("postgres: failed to scan row: %w", err)
		}

		var metadata *structpb.Struct
		if len(metadataJSON) > 0 {
			metadata = new(structpb.Struct)
			err = metadata.UnmarshalJSON(metadataJSON)
			if err != nil {
				return nil, fmt.Errorf("postgres: failed to unmarshal lease metadata: %w", err)
			}
		}

		leases = append(leases, &databroker.Lease{
			Name:      name,
			Id:        id,
			ExpiresAt: timestamppb.New(expiresAt.Time),
			Metadata:  metadata,
		})
	}
	err = rows.Err()
	if err != nil {
		return nil, fmt.Errorf("postgres: error iterating over rows: %w", err)
	}

	return leases, nil
}

func listServices(ctx context.Context, q querier) ([]*registry.Service, error) {
	var services []*registry.Service

	query := `
		SELECT kind, endpoint
		FROM  ` + schemaName + `.` + servicesTableName + `
		ORDER BY kind, endpoint
	`
	rows, err := q.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("postgres: failed to execute query: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var kind, endpoint string
		err = rows.Scan(&kind, &endpoint)
		if err != nil {
			return nil, fmt.Errorf("postgres: failed to scan row: %w", err)
		}

		services = append(services, &registry.Service{
			Kind:     registry.ServiceKind(registry.ServiceKind_value[kind]),
			Endpoint: endpoint,
		})
	}
	err = rows.Err()
	if err != nil {
		return nil, fmt.Errorf("postgres: error iterating over rows: %w", err)
	}

	return services, nil
}

func listTypes(ctx context.Context, q querier) ([]string, error) {
	query := `
		SELECT DISTINCT type
		FROM ` + schemaName + `.` + recordsTableName + `
	`
	rows, err := q.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("postgres: failed to execute query: %w", err)
	}
	defer rows.Close()

	var types []string
	for rows.Next() {
		var recordType string
		err = rows.Scan(&recordType)
		if err != nil {
			return nil, fmt.Errorf("postgres: failed to scan row: %w", err)
		}

		types = append(types, recordType)
	}
	err = rows.Err()
	if err != nil {
		return nil, fmt.Errorf("postgres: error iterating over rows: %w", err)
	}

	sort.Strings(types)
	return types, nil
}

func maybeAcquireLease(
	ctx context.Context,
	q querier,
	leaseName, leaseID string,
	ttl time.Duration,
	metadata *structpb.Struct,
) (leaseHolderID string, err error) {
	var metadataJSON []byte
	if metadata != nil {
		metadataJSON, err = metadata.MarshalJSON()
		if err != nil {
			return "", fmt.Errorf("error marshaling metadata: %w", err)
		}
	}

	tbl := schemaName + "." + leasesTableName
	expiresAt := timestamptzFromTimestamppb(timestamppb.New(time.Now().Add(ttl)))
	now := timestamptzFromTimestamppb(timestamppb.Now())
	err = q.QueryRow(ctx, `
		INSERT INTO `+tbl+` (name, id, expires_at, metadata)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (name) DO UPDATE
		SET id=CASE 
					WHEN `+tbl+`.expires_at<$5 OR `+tbl+`.id=$2 THEN $2
					ELSE `+tbl+`.id END,
		    expires_at=CASE
					WHEN `+tbl+`.expires_at<$5 OR `+tbl+`.id=$2 THEN $3
					ELSE `+tbl+`.expires_at
				END,
				metadata=CASE 
					WHEN `+tbl+`.id=$2 THEN COALESCE($4, `+tbl+`.metadata)
					WHEN `+tbl+`.expires_at<$5 THEN $4
					ELSE `+tbl+`.metadata
				END
		RETURNING `+tbl+`.id
	`, leaseName, leaseID, expiresAt, metadataJSON, now).Scan(&leaseHolderID)
	return leaseHolderID, err
}

// putRecordAndChange writes a record and its change entry. With
// ifMatchVersion set, the write is a compare-and-swap: it only happens when
// the stored version equals record.Version (0 for a record that does not
// exist yet). Postgres evaluates the version predicate against the latest
// committed row, after waiting for any concurrent writer to that row, so
// this stays correct against ordinary writers that take no locks at all.
func putRecordAndChange(ctx context.Context, tx readWriteTransactionForRecordChanges, record *databroker.Record, ifMatchVersion bool) error {
	data, err := jsonbFromAny(record.GetData())
	if err != nil {
		return fmt.Errorf("postgres: failed to convert any to json: %w", err)
	}

	modifiedAt := timestamptzFromTimestamppb(record.GetModifiedAt())
	deletedAt := timestamptzFromTimestamppb(record.GetDeletedAt())
	indexCIDR := &pgtype.Text{Valid: false}
	if cidr := storage.GetRecordIndexCIDR(record.GetData()); cidr != nil {
		indexCIDR.String = cidr.String()
		indexCIDR.Valid = true
	}

	tbl := schemaName + "." + recordsTableName
	query := `
		WITH t1 AS (
			INSERT INTO ` + schemaName + `.` + recordChangesTableName + ` (type, id, data, modified_at, deleted_at)
			VALUES ($1, $2, $3, $4, $5)
			RETURNING *
		)
	`
	args := []any{
		record.GetType(), record.GetId(), data, modifiedAt, deletedAt,
	}
	// versionMatches is appended to the write's WHERE clause when the write
	// is conditional, so a row whose version changed is left untouched and
	// the statement returns no rows
	versionMatches := ""
	if ifMatchVersion {
		args = append(args, record.GetVersion())
		versionMatches = ` ` + tbl + `.version=$` + strconv.Itoa(len(args))
	}
	if record.GetDeletedAt() == nil {
		args = append(args, indexCIDR)
		cidrArg := `$` + strconv.Itoa(len(args))
		set := `
			SET version=(SELECT version FROM t1), data=$3, modified_at=$4, index_cidr=` + cidrArg
		if ifMatchVersion && record.GetVersion() > 0 {
			// a record read at version > 0 must still exist to be written.
			// Deletes remove the row, so an upsert would re-create it
			query += `
				UPDATE ` + tbl + set + `
				WHERE type=$1 AND id=$2 AND` + versionMatches
		} else {
			query += `
				INSERT INTO ` + tbl + ` (type, id, version, data, modified_at, index_cidr)
				VALUES ($1, $2, (SELECT version FROM t1), $3, $4, ` + cidrArg + `)
				ON CONFLICT (type, id) DO UPDATE` + set
			if ifMatchVersion {
				query += ` WHERE` + versionMatches
			}
		}
	} else {
		query += `
			DELETE FROM ` + tbl + `
			WHERE type=$1 AND id=$2`
		if ifMatchVersion {
			query += ` AND` + versionMatches
		}
	}
	query += `
		RETURNING ` + tbl + `.version
	`
	err = tx.QueryRow(ctx, query, args...).Scan(&record.Version)
	if err == nil {
		return nil
	}
	if !isNotFound(err) {
		return fmt.Errorf("postgres: failed to execute query: %w", err)
	}
	if !ifMatchVersion {
		// deleting a record that does not exist is a no-op
		return nil
	}

	// the conditional write matched nothing. Read the stored version for the
	// error message only: a concurrent delete may already have taken it back
	// to 0, but the write did not happen, so a create or update is a
	// mismatch regardless. A delete of an absent record at version 0 is a
	// no-op, which is the one case CheckRecordVersion accepts.
	current, err := getRecordVersion(ctx, tx, record.GetType(), record.GetId())
	if err != nil {
		return err
	}
	if record.GetDeletedAt() != nil {
		return storage.CheckRecordVersion(record, current)
	}
	return storage.NewRecordVersionMismatchError(record, current)
}

// getRecordVersion returns the stored version of a record, or 0 when there is
// none, without fetching its data.
func getRecordVersion(ctx context.Context, q querier, recordType, recordID string) (uint64, error) {
	var version uint64
	err := q.QueryRow(ctx, `
		SELECT version
		  FROM `+schemaName+`.`+recordsTableName+`
		 WHERE type=$1 AND id=$2`,
		recordType, recordID).Scan(&version)
	if isNotFound(err) {
		return 0, nil
	}
	return version, err
}

// putRecordsIfMatchVersion writes the records in one transaction, and only if
// every record's Version equals the version currently stored (0 when absent).
// Otherwise nothing is written and databroker.ErrRecordVersionMismatch is
// returned. Rows are written in a stable order so concurrent batches cannot
// deadlock.
func putRecordsIfMatchVersion(ctx context.Context, p *pgxpool.Pool, records []*databroker.Record) error {
	if err := storage.CheckDistinctRecords(records); err != nil {
		return err
	}

	return withReadWriteTransactionForRecordChanges(ctx, p, func(tx readWriteTransactionForRecordChanges) error {
		for _, record := range slices.SortedFunc(slices.Values(records), storage.CompareRecords) {
			if err := putRecordAndChange(ctx, tx, record, true); err != nil {
				return err
			}
		}
		return nil
	})
}

// putRecords writes the records unconditionally in one transaction.
func putRecords(ctx context.Context, p *pgxpool.Pool, records []*databroker.Record) error {
	return withReadWriteTransactionForRecordChanges(ctx, p, func(tx readWriteTransactionForRecordChanges) error {
		for _, record := range records {
			if err := putRecordAndChange(ctx, tx, record, false); err != nil {
				return err
			}
		}
		return nil
	})
}

// patchRecord updates specific fields of an existing record.
func patchRecord(
	ctx context.Context, p *pgxpool.Pool, record *databroker.Record, fields *fieldmaskpb.FieldMask,
) error {
	return withReadWriteTransactionForRecordChanges(ctx, p, func(tx readWriteTransactionForRecordChanges) error {
		existing, err := getRecord(ctx, tx, record.GetType(), record.GetId(), lockModeUpdate)
		if isNotFound(err) {
			return storage.ErrNotFound
		} else if err != nil {
			return err
		}

		if err := storage.PatchRecord(existing, record, fields); err != nil {
			return err
		}

		if err := putRecordAndChange(ctx, tx, record, false); err != nil {
			return err
		}
		return nil
	})
}

func putService(ctx context.Context, q querier, svc *registry.Service, expiresAt time.Time) error {
	query := `
		INSERT INTO ` + schemaName + `.` + servicesTableName + ` (kind, endpoint, expires_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (kind, endpoint) DO UPDATE
		SET expires_at=$3
	`
	_, err := q.Exec(ctx, query, svc.GetKind().String(), svc.GetEndpoint(), expiresAt)
	return err
}

func setCheckpoint(ctx context.Context, q querier, serverVersion, recordVersion uint64) error {
	var sv, rv pgtype.Numeric
	err := sv.Scan(strconv.FormatUint(serverVersion, 10))
	if err != nil {
		return err
	}
	err = rv.Scan(strconv.FormatUint(recordVersion, 10))
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `
		UPDATE `+schemaName+`.`+checkpointsTableName+`
		SET server_version=$1, record_version=$2
	`, sv, rv)
	return err
}

func setOptions(ctx context.Context, q querier, recordType string, options *databroker.Options) error {
	if proto.Equal(options, new(databroker.Options)) {
		_, err := q.Exec(ctx, `
			DELETE FROM `+schemaName+`.`+recordOptionsTableName+`
			WHERE type=$1
		`, recordType)
		return err
	}

	capacity := pgtype.Int8{}
	if options != nil && options.Capacity != nil {
		capacity.Int64 = int64(options.GetCapacity())
		capacity.Valid = true
	}

	ttl := pgtype.Int8{}
	if options != nil && options.Ttl != nil {
		ttl.Int64 = int64(options.GetTtl().AsDuration())
		ttl.Valid = true
	}

	_, err := q.Exec(ctx, `
		INSERT INTO `+schemaName+`.`+recordOptionsTableName+` (type, capacity, fields, ttl)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (type) DO UPDATE
		SET capacity=$2, fields=$3, ttl=$4
	`, recordType, capacity, options.GetIndexableFields(), ttl)
	return err
}

func signalRecordChange(ctx context.Context, q querier) error {
	_, err := q.Exec(ctx, `NOTIFY `+recordChangeNotifyName)
	return err
}

func signalServiceChange(ctx context.Context, q querier) error {
	_, err := q.Exec(ctx, `NOTIFY `+serviceChangeNotifyName)
	return err
}

func jsonbFromAny(a *anypb.Any) ([]byte, error) {
	if a == nil {
		return nil, nil
	}

	return protojson.Marshal(a)
}

func timestamppbFromTimestamptz(ts pgtype.Timestamptz) *timestamppb.Timestamp {
	if !ts.Valid {
		return nil
	}
	return timestamppb.New(ts.Time)
}

func timestamptzFromTimestamppb(ts *timestamppb.Timestamp) pgtype.Timestamptz {
	if !ts.IsValid() {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: ts.AsTime(), Valid: true}
}

func isNotFound(err error) bool {
	return errors.Is(err, pgx.ErrNoRows) || errors.Is(err, storage.ErrNotFound)
}

func isUnknownType(err error) bool {
	if err == nil {
		return false
	}

	return errors.Is(err, protoregistry.NotFound) ||
		strings.Contains(err.Error(), "unable to resolve") // protojson doesn't wrap errors so check for the string
}

func collectRecord(row pgx.CollectableRow) (*databroker.Record, error) {
	var recordType, id string
	var version uint64
	var data []byte
	var modifiedAt pgtype.Timestamptz
	var deletedAt pgtype.Timestamptz
	err := row.Scan(&recordType, &id, &version, &data, &modifiedAt, &deletedAt)
	if err != nil {
		return nil, fmt.Errorf("postgres: failed to scan row: %w", err)
	}

	a, err := protoutil.UnmarshalAnyJSON(data)
	if isUnknownType(err) || len(data) == 0 {
		a = protoutil.ToAny(protoutil.ToStruct(map[string]string{
			"id": id,
		}))
	} else if err != nil {
		return nil, fmt.Errorf("postgres: failed to unmarshal data: %w", err)
	}

	return &databroker.Record{
		Version:    version,
		Type:       recordType,
		Id:         id,
		Data:       a,
		ModifiedAt: timestamppbFromTimestamptz(modifiedAt),
		DeletedAt:  timestamppbFromTimestamptz(deletedAt),
	}, nil
}
