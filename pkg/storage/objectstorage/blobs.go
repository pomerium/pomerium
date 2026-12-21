package objectstorage

// We store all records in-memory. Persistence and coordination is done via
// object storage. The object store must support:
//   - atomic create-if-absent puts
//   - atomic overwrite-if-unchanged puts, by ETag or generation (only used for
//     leases)
//   - strongly consistent reads and lists
//
// Files in the wal and snapshots folders are immutable. Files in the leases and
// registry folders are overwritten.
//
// We have the following layout:
//
// v1/
//   leases/
//   registry/
//   snapshots/
//   wal/
//
// # WAL
//
// All changes are written to the wal folder. Each file is a single entry, named
// with a 20 digit, base-10, 0-padded sequence number. Sequence numbers start at
// 1, increase by 1 with each entry and are never reset or reused. They are
// internal to this backend and are distinct from record versions.
//
// An entry is a protobuf encoded databroker.ChangeLogEntry. It contains a unique
// id, a timestamp and a list of changes, which are applied atomically. Each
// change is a databroker.Change, which is one of:
//   - a record, with its assigned record version. Deletes are tombstoned records.
//   - databroker options for a record type
//   - a checkpoint
//   - a clear, with a new, randomly generated server version
//
// A Put or Patch is always written as a single entry, including any deletions
// needed to enforce capacity, so that it is applied atomically. Concurrent
// operations may be combined into one entry.
//
// To write an entry:
//   1. Starting from in-memory state with every entry up to sequence N applied,
//      evaluate the operation (check record versions, apply patches, enforce
//      capacity) and assign the next record versions.
//   2. Write the entry to sequence N+1 with a create-if-absent put.
//   3. If the file already exists, read it. If it has our entry id, an earlier
//      attempt succeeded, so continue to step 4. Otherwise apply it and go back to
//      step 1. The operation must be re-evaluated, not just written to the next
//      sequence number, because the state it was based on has changed.
//   4. Apply the entry and acknowledge the write.
//
// The first entry in an empty store is a clear, which sets the initial server
// version. If multiple replicas race to create it, the losers use the winner's.
//
// A clear removes all records and options, resets the checkpoint and aborts any
// active syncs. Leases are kept.
//
// # Snapshots
//
// Each file in the snapshots folder is of the form "{sequence}.zst", where
// sequence is the 20 digit, base-10, 0-padded sequence number of the last entry
// included in the snapshot. The file is a zstd compressed, protodelim encoded
// stream of databroker.Change messages, which reproduce the state when applied in
// order:
//   1. A clear, with the server version and latest record version.
//   2. The checkpoint, if there is one.
//   3. All the options.
//   4. All the records, in no particular order. Deleted records are not included.
//
// Snapshots are written with a create-if-absent put. If the file already exists
// another replica wrote the same snapshot and there is nothing to do.
//
// # Cleanup
//
// Snapshots only include wal entries that are at least an hour old, so the wal
// always contains at least the last hour of changes, and everything included in a
// snapshot can be deleted. The age of an entry is based on the last modified time
// reported by the object store.
//
// Clean removes changes older than CleanOptions.RemoveRecordChangesBefore from
// the in-memory list used by Sync. It then creates a snapshot if there are enough
// entries that are old enough: at least 1,000, or any if it has been 10 minutes
// since the last snapshot.
//
// The newest snapshot must never be deleted, and a wal entry must only be deleted
// if there is a snapshot at or past its sequence number. Bucket lifecycle rules
// must not be used to expire these files.
//
// # Loading and detecting changes
//
// On start, the wal is listed, then the snapshots. The newest snapshot is loaded
// and then all the wal entries after it are replayed. There may be a lot of
// entries, so they are read in parallel, but applied in order. If a snapshot or
// wal entry is deleted while loading, start again.
//
// To detect changes we periodically poll the next sequence number. If the file
// exists, we apply entries until we reach one that doesn't, at which point we are
// caught up.
//
// Sync uses record versions, not sequence numbers, and is served from an
// in-memory list of recent record changes, which is rebuilt from the wal on
// start. Requests for changes from before the start of that list fail with
// ErrInvalidRecordVersion.
//
// Reads are served from memory, so they may be stale by up to the poll interval
// when a record was written by another replica.
//
// # Leases
//
// Leases are stored in the leases folder. A sha-256, hex-encoded (lowercase)
// hash of the lease name is used as the file name. The file contains the
// protobuf encoded databroker.Lease. This includes the lease name, so that leases
// can be listed.
//
// To acquire, renew or release a lease:
//   1. Read the file.
//   2. If it does not exist, write the lease with a create-if-absent put.
//   3. If it exists and either has our lease id or has expired, overwrite it with
//      a put conditional on it being unchanged since we read it. When renewing
//      with nil metadata, the existing metadata is preserved.
//   4. If it exists, has a different lease id and has not expired, return false.
//      Waiting and retrying is up to the caller.
//   5. If a conditional put fails because of a conflict, go back to step 1.
//
// A lease is released by renewing it with a negative TTL, so that it is already
// expired.
//
// # Registry
//
// Service registrations are stored in the registry folder, not in the wal, because
// they are short-lived and frequently renewed. Each file is a single service. A
// sha-256, hex-encoded (lowercase) hash of the service kind and endpoint is used
// as the file name. The file contains a protobuf encoded
// registry.ServiceRegistration. The endpoint may include credentials, so it must
// not be used in the file name or logged.
//
// Report overwrites the file for each service with a new expiration. The put is
// unconditional because every report for a service is equivalent. Registrations
// have a TTL of 2 minutes and services are asked to report every minute.
//
// List lists the folder, reads any files whose ETag has changed since they were
// last read, and ignores registrations that have expired.
//
// Watch does the same every 30 seconds, and immediately after a local Report. The
// polling is shared by all the watchers on a replica and only runs while there are
// any. The list of services is only sent when it changes.
//
// Clean deletes registrations that expired more than an hour ago. If a service
// reports at the same time its registration may be deleted, in which case it is
// added back by the next report.
