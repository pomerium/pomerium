// Package bucket implements a databroker storage backend that replicas share
// through one object storage bucket, without a database or a network between
// replicas.
//
// Each replica keeps every record in a local in-memory backend, which serves
// reads, versions and sync streams. A put is written to the bucket first and
// then applied locally. Each replica lists the bucket at a fixed interval and
// applies the objects that changed, so a change made on one replica reaches
// the others within one interval. A read of a record that the local copy does
// not have yet falls through to the bucket. Leases are objects written with
// the provider's preconditions, so one replica at a time holds each lease.
package bucket

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	oteltrace "go.opentelemetry.io/otel/trace"
	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/health"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/storage/blob/providers"
)

const (
	recordsPrefix = "records/"
	leasesPrefix  = "leases/"

	// DefaultPollInterval bounds how long a change takes to reach other
	// replicas. Each poll lists the whole bucket.
	DefaultPollInterval = 10 * time.Second

	// missTTL limits reads of an absent record to one bucket read per period.
	missTTL = 2 * time.Second
)

// entry is what this replica last saw of a record object in the bucket.
type entry struct {
	sum        checksum
	recordType string
	deleted    bool
	modTime    time.Time
}

// Backend is a storage.Backend shared through a bucket.
type Backend struct {
	*localStore // Pebble-free indexed in-memory local copy

	objects          *objects
	replicaID        string
	interval         time.Duration
	fullSyncInterval time.Duration
	snapshotInterval time.Duration
	stripes          [64]sync.Mutex

	hlcNano        atomic.Int64
	dirtySinceSnap atomic.Int64

	mu            sync.Mutex
	entries       map[string]entry
	misses        map[string]time.Time
	seenMarkers   map[string]int64
	lastChangeKey string
	lastFullSync  time.Time
	lastSnapshot  time.Time

	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// Option configures a Backend.
type Option func(*Backend)

// WithPollInterval sets how often the backend polls for changes.
func WithPollInterval(d time.Duration) Option {
	return func(b *Backend) { b.interval = d }
}

// WithFullSyncInterval sets how often the backend performs a full safety-net list.
func WithFullSyncInterval(d time.Duration) Option {
	return func(b *Backend) { b.fullSyncInterval = d }
}

// WithSnapshotInterval sets how often the snapshot lease holder writes a compacted snapshot.
func WithSnapshotInterval(d time.Duration) Option {
	return func(b *Backend) { b.snapshotInterval = d }
}

// Open opens the bucket at uri and returns a backend that has loaded every
// record in it.
func Open(ctx context.Context, tracerProvider oteltrace.TracerProvider, uri string, sharedKey []byte, opts ...Option) (*Backend, error) {
	bucket, err := providers.OpenBucket(ctx, uri)
	if err != nil {
		return nil, err
	}
	b, err := New(ctx, tracerProvider, bucket, sharedKey, opts...)
	if err != nil {
		bucket.Close()
		return nil, err
	}
	return b, nil
}

// New returns a backend for bucket that has loaded every record in it.
// Objects are encrypted with sharedKey. Close closes the bucket.
func New(ctx context.Context, _ oteltrace.TracerProvider, bucket *blob.Bucket, sharedKey []byte, opts ...Option) (*Backend, error) {
	aead, err := cryptutil.NewAEADCipher(sharedKey)
	if err != nil {
		return nil, err
	}
	b := &Backend{
		localStore:       newLocalStore(),
		objects:          newObjects(bucket, aead),
		replicaID:        randomHex(6),
		interval:         DefaultPollInterval,
		fullSyncInterval: DefaultFullSyncInterval,
		snapshotInterval: DefaultSnapshotInterval,
		entries:          make(map[string]entry),
		misses:           make(map[string]time.Time),
		seenMarkers:      make(map[string]int64),
		lastSnapshot:     time.Now(),
		done:             make(chan struct{}),
	}
	for _, opt := range opts {
		opt(b)
	}
	if b.objects.provider == emulated {
		log.Ctx(ctx).Warn().Msg("databroker/bucket: this bucket has no native conditional writes; use it only with replicas in one process")
	}
	if err := b.loadInitial(ctx); err != nil {
		b.localStore.Close()
		health.ReportError(health.StorageBackend, err, health.StrAttr("backend", "bucket"))
		return nil, fmt.Errorf("databroker/bucket: initial load: %w", err)
	}
	health.ReportRunning(health.StorageBackend, health.StrAttr("backend", "bucket"))

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	b.cancel = cancel
	go b.run(runCtx)
	return b, nil
}

// Close stops polling and closes the local copy and the bucket.
func (b *Backend) Close() error {
	b.closeOnce.Do(func() {
		b.cancel()
		<-b.done
		b.closeErr = errors.Join(b.localStore.Close(), b.objects.bucket.Close())
	})
	return b.closeErr
}

func (b *Backend) run(ctx context.Context) {
	defer close(b.done)
	ticker := time.NewTicker(b.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := b.poll(ctx); err != nil && ctx.Err() == nil {
			log.Ctx(ctx).Error().Err(err).Msg("databroker/bucket: poll")
		}
		b.maybeWriteSnapshot(ctx)
	}
}

func (b *Backend) maybeWriteSnapshot(ctx context.Context) {
	b.mu.Lock()
	since := time.Since(b.lastSnapshot)
	b.mu.Unlock()
	if b.dirtySinceSnap.Load() < snapshotMinChanges && since < b.snapshotInterval {
		return
	}
	if err := b.WriteSnapshot(ctx); err != nil && ctx.Err() == nil {
		log.Ctx(ctx).Error().Err(err).Msg("databroker/bucket: snapshot")
	}
}

func (b *Backend) loadInitial(ctx context.Context) error {
	loaded, err := b.loadSnapshot(ctx)
	if err != nil {
		return err
	}
	if loaded {
		return b.pollChanges(ctx)
	}
	// Capture the current change-marker high-water mark before listing records/
	// so any write concurrent with the initial full list is caught on the next poll.
	if markers, merr := b.objects.list(ctx, changesPrefix); merr == nil && len(markers) > 0 {
		last := markers[len(markers)-1].key
		lastTS, _ := parseMarkerNano(last)
		cutoff := lastTS - (2 * markerLagWindow).Nanoseconds()
		b.observeHLC(last)
		b.mu.Lock()
		b.lastChangeKey = last
		for _, m := range markers {
			if ts, ok := parseMarkerNano(m.key); ok && ts >= cutoff {
				b.seenMarkers[m.key] = ts
			}
		}
		b.mu.Unlock()
	}
	if err := b.fullPoll(ctx); err != nil {
		return err
	}
	return b.pollChanges(ctx)
}

// poll applies incremental change markers, falling back to a full safety-net
// list every fullSyncInterval.
func (b *Backend) poll(ctx context.Context) error {
	b.mu.Lock()
	dueFull := b.lastFullSync.IsZero() || time.Since(b.lastFullSync) >= b.fullSyncInterval
	b.mu.Unlock()
	if dueFull {
		if err := b.fullPoll(ctx); err != nil {
			return err
		}
	}
	return b.pollChanges(ctx)
}

// fullPoll lists all records/ objects and applies any that changed since the
// last observation.
func (b *Backend) fullPoll(ctx context.Context) error {
	start := time.Now()
	objs, err := b.objects.list(ctx, recordsPrefix)
	if err != nil {
		return err
	}

	listed := make(map[string]struct{}, len(objs))
	var changed []string
	b.mu.Lock()
	for _, o := range objs {
		listed[o.key] = struct{}{}
		e, ok := b.entries[o.key]
		if !ok || e.sum != o.sum {
			changed = append(changed, o.key)
		} else {
			e.modTime = o.modTime
			b.entries[o.key] = e
		}
	}
	for key, e := range b.entries {
		if _, ok := listed[key]; !ok && e.modTime.Before(start) {
			delete(b.entries, key) // removed by Clean
		}
	}
	b.lastFullSync = start
	b.mu.Unlock()

	eg, ctx := errgroup.WithContext(ctx)
	eg.SetLimit(16)
	for _, key := range changed {
		eg.Go(func() error {
			mu := b.stripe(key)
			mu.Lock()
			defer mu.Unlock()
			if err := b.refreshLocked(ctx, key); err != nil && gcerrors.Code(err) != gcerrors.NotFound {
				log.Ctx(ctx).Error().Err(err).Str("key", key).Msg("databroker/bucket: refresh")
			}
			return ctx.Err()
		})
	}
	return eg.Wait()
}

// refreshLocked reads one record object and applies it to the local copy. The
// caller holds the key's stripe lock.
func (b *Backend) refreshLocked(ctx context.Context, key string) error {
	plaintext, sum, err := b.objects.read(ctx, key)
	if sum == (checksum{}) {
		return err
	}
	b.mu.Lock()
	e, ok := b.entries[key]
	b.mu.Unlock()
	if ok && e.sum == sum {
		return nil
	}
	record := new(databroker.Record)
	if err == nil {
		err = proto.Unmarshal(plaintext, record)
	}
	if err != nil {
		// remember the object, so it is read again only when it changes
		b.setEntry(key, entry{sum: sum, modTime: time.Now()})
		return fmt.Errorf("databroker/bucket: %s: %w", key, err)
	}
	b.setEntry(key, entry{sum: sum, recordType: record.GetType(), deleted: record.GetDeletedAt() != nil, modTime: time.Now()})
	if record.GetDeletedAt() != nil {
		if _, err := b.localStore.Get(ctx, record.GetType(), record.GetId()); storage.IsNotFound(err) {
			return nil
		}
	}
	_, err = b.localStore.Put(ctx, []*databroker.Record{record})
	return err
}

// Get returns a record from the local copy. A record that the local copy does
// not know is read from the bucket, so a record written by another replica is
// readable before the next poll.
func (b *Backend) Get(ctx context.Context, recordType, recordID string) (*databroker.Record, error) {
	record, err := b.localStore.Get(ctx, recordType, recordID)
	if !storage.IsNotFound(err) {
		return record, err
	}

	key := recordKey(recordType, recordID)
	now := time.Now()
	b.mu.Lock()
	_, known := b.entries[key]
	until, missed := b.misses[key]
	b.mu.Unlock()
	if known || (missed && now.Before(until)) {
		return nil, err
	}

	mu := b.stripe(key)
	mu.Lock()
	refreshErr := b.refreshLocked(ctx, key)
	mu.Unlock()
	if gcerrors.Code(refreshErr) == gcerrors.NotFound {
		b.mu.Lock()
		if len(b.misses) > 4096 {
			maps.DeleteFunc(b.misses, func(_ string, until time.Time) bool { return now.After(until) })
		}
		b.misses[key] = now.Add(missTTL)
		b.mu.Unlock()
		return nil, err
	} else if refreshErr != nil {
		return nil, refreshErr
	}
	return b.localStore.Get(ctx, recordType, recordID)
}

// SyncLatest serves a query from the local copy. A record that the query names
// by id is first read like Get, so it is found before the next poll.
func (b *Backend) SyncLatest(ctx context.Context, recordType string, filter storage.FilterExpression) (uint64, uint64, storage.RecordIterator, error) {
	if id, ok := filterID(filter); ok && recordType != "" {
		if _, err := b.Get(ctx, recordType, id); err != nil && !storage.IsNotFound(err) {
			return 0, 0, nil, err
		}
	}
	return b.localStore.SyncLatest(ctx, recordType, filter)
}

func filterID(filter storage.FilterExpression) (string, bool) {
	switch f := filter.(type) {
	case storage.OrFilterExpression:
		for _, e := range f {
			if id, ok := filterID(e); ok {
				return id, true
			}
		}
	case storage.SimpleFilterExpression:
		if f.Operator == storage.FilterExpressionOperatorEquals && slices.Equal(f.Fields, []string{"id"}) {
			return f.Value.GetStringValue(), true
		}
	}
	return "", false
}

// Put writes records to the bucket, then to the local copy. With
// storage.WithIfMatchVersion each record is checked against the local copy and
// written with the provider's precondition, so a concurrent change on another
// replica fails the put. Records are written one at a time: when one fails,
// the records before it are kept.
func (b *Backend) Put(ctx context.Context, records []*databroker.Record, opts ...storage.PutOption) (uint64, error) {
	options := storage.GetPutOptions(opts...)
	if options.IfMatchVersion {
		if err := storage.CheckDistinctRecords(records); err != nil {
			return 0, err
		}
	}
	keys := make([]string, len(records))
	for i, record := range records {
		keys[i] = recordKey(record.GetType(), record.GetId())
	}
	defer b.lock(keys)()

	if options.IfMatchVersion {
		for _, record := range records {
			var current uint64
			existing, err := b.localStore.Get(ctx, record.GetType(), record.GetId())
			if err == nil {
				current = existing.GetVersion()
			} else if !storage.IsNotFound(err) {
				return 0, err
			}
			if err := storage.CheckRecordVersion(record, current); err != nil {
				return 0, err
			}
		}
	}

	for i, record := range records {
		var cond *precondition
		if options.IfMatchVersion {
			b.mu.Lock()
			e, ok := b.entries[keys[i]]
			b.mu.Unlock()
			cond = &precondition{exists: ok, sum: e.sum}
		}
		err := b.writeRecord(ctx, keys[i], record, cond)
		if err != nil {
			serverVersion, applyErr := b.localStore.Put(ctx, records[:i])
			if errors.Is(err, errConflict) {
				err = fmt.Errorf("record (type=%s id=%s) changed on another replica: %w",
					record.GetType(), record.GetId(), databroker.ErrRecordVersionMismatch)
				if refreshErr := b.refreshLocked(ctx, keys[i]); refreshErr != nil {
					log.Ctx(ctx).Error().Err(refreshErr).Str("key", keys[i]).Msg("databroker/bucket: refresh")
				}
			}
			return serverVersion, errors.Join(err, applyErr)
		}
	}
	return b.localStore.Put(ctx, records)
}

func (b *Backend) writeRecord(ctx context.Context, key string, record *databroker.Record, cond *precondition) error {
	stored := proto.CloneOf(record)
	stored.Version = 0
	stored.ModifiedAt = timestamppb.Now()
	plaintext, err := proto.Marshal(stored)
	if err != nil {
		return err
	}
	sum, err := b.objects.write(ctx, key, plaintext, cond)
	if err != nil {
		return err
	}
	// Marker must be written after the record so a failed or lost CAS write never publishes a phantom hint.
	if err := b.writeChangeMarker(ctx, changeOpRecord, key); err != nil {
		return fmt.Errorf("databroker/bucket: write change marker for %s: %w", key, err)
	}
	b.setEntry(key, entry{sum: sum, recordType: record.GetType(), deleted: record.GetDeletedAt() != nil, modTime: time.Now()})
	return nil
}

// Patch updates fields of existing records with conditional puts.
func (b *Backend) Patch(ctx context.Context, records []*databroker.Record, fields *fieldmaskpb.FieldMask) (uint64, []*databroker.Record, error) {
	var serverVersion uint64
	var patched []*databroker.Record
	for _, record := range records {
		for attempt := 0; ; attempt++ {
			existing, err := b.Get(ctx, record.GetType(), record.GetId())
			if storage.IsNotFound(err) {
				break
			} else if err != nil {
				return serverVersion, patched, err
			}
			next := proto.CloneOf(record)
			if err := storage.PatchRecord(existing, next, fields); err != nil {
				return serverVersion, patched, err
			}
			next.Version = existing.GetVersion()
			batch := []*databroker.Record{next}
			serverVersion, err = b.Put(ctx, batch, storage.WithIfMatchVersion())
			if err == nil {
				patched = append(patched, batch[0])
				break
			} else if !databroker.IsRecordVersionMismatch(err) || attempt == 4 {
				return serverVersion, patched, err
			}
		}
	}
	return serverVersion, patched, nil
}

// Lease acquires, renews or (with a negative ttl) releases a lease.
func (b *Backend) Lease(ctx context.Context, leaseName, leaseID string, ttl time.Duration, metadata *structpb.Struct) (bool, error) {
	key := leasesPrefix + url.PathEscape(leaseName)
	cond := &precondition{}
	plaintext, sum, err := b.objects.read(ctx, key)
	if err == nil {
		current := new(databroker.Lease)
		if err := proto.Unmarshal(plaintext, current); err != nil {
			return false, err
		}
		if current.GetId() != leaseID && current.GetExpiresAt().AsTime().After(time.Now()) {
			return false, nil
		}
		if metadata == nil && current.GetId() == leaseID {
			metadata = current.GetMetadata()
		}
		cond = &precondition{exists: true, sum: sum}
	} else if gcerrors.Code(err) != gcerrors.NotFound {
		return false, err
	}

	plaintext, err = proto.Marshal(&databroker.Lease{
		Name:      leaseName,
		Id:        leaseID,
		ExpiresAt: timestamppb.New(time.Now().Add(ttl)),
		Metadata:  metadata,
	})
	if err != nil {
		return false, err
	}
	_, err = b.objects.write(ctx, key, plaintext, cond)
	if errors.Is(err, errConflict) {
		return false, nil
	}
	return err == nil, err
}

// ListLeases lists the leases in the bucket.
func (b *Backend) ListLeases(ctx context.Context) ([]*databroker.Lease, error) {
	objs, err := b.objects.list(ctx, leasesPrefix)
	if err != nil {
		return nil, err
	}
	var leases []*databroker.Lease
	for _, o := range objs {
		plaintext, _, err := b.objects.read(ctx, o.key)
		if gcerrors.Code(err) == gcerrors.NotFound {
			continue
		} else if err != nil {
			return nil, err
		}
		lease := new(databroker.Lease)
		if err := proto.Unmarshal(plaintext, lease); err != nil {
			return nil, err
		}
		leases = append(leases, lease)
	}
	return leases, nil
}

// Clean cleans the local copy and removes deleted and expired record objects
// from the bucket. Every replica runs it; removing an object twice is harmless.
func (b *Backend) Clean(ctx context.Context, options storage.CleanOptions) error {
	if err := b.localStore.Clean(ctx, options); err != nil {
		return err
	}
	now := time.Now()
	var stale []string
	b.mu.Lock()
	for key, e := range b.entries {
		ttl := options.RecordTTLs[e.recordType]
		if (e.deleted && e.modTime.Before(options.RemoveRecordChangesBefore)) ||
			(ttl > 0 && e.modTime.Before(now.Add(-ttl-2*b.interval))) {
			stale = append(stale, key)
		}
	}
	b.mu.Unlock()
	for _, key := range stale {
		mu := b.stripe(key)
		mu.Lock()
		err := b.objects.delete(ctx, key)
		if err == nil {
			b.mu.Lock()
			delete(b.entries, key)
			b.mu.Unlock()
		}
		mu.Unlock()
		if err != nil {
			return err
		}
	}
	// Prune old change markers beyond 2x fullSyncInterval.
	cutoff := now.Add(-2 * b.fullSyncInterval).UnixNano()
	if markers, err := b.objects.list(ctx, changesPrefix); err == nil {
		for _, m := range markers {
			if ts, ok := parseMarkerNano(m.key); ok && ts < cutoff {
				_ = b.objects.delete(ctx, m.key)
			}
		}
	}
	return nil
}

// Clear removes every record, change marker, and snapshot from the bucket and
// the local copy, then emits a clear marker so peers clear on their next poll.
func (b *Backend) Clear(ctx context.Context) error {
	for _, prefix := range []string{recordsPrefix, changesPrefix} {
		objs, err := b.objects.list(ctx, prefix)
		if err != nil {
			return err
		}
		for _, o := range objs {
			if err := b.objects.delete(ctx, o.key); err != nil {
				return err
			}
		}
	}
	_ = b.objects.delete(ctx, snapshotKey)
	if err := b.writeChangeMarker(ctx, changeOpClear, ""); err != nil {
		return fmt.Errorf("databroker/bucket: write clear marker: %w", err)
	}
	b.mu.Lock()
	clear(b.entries)
	clear(b.misses)
	clear(b.seenMarkers)
	b.mu.Unlock()
	return b.localStore.Clear(ctx)
}

func (b *Backend) setEntry(key string, e entry) {
	b.mu.Lock()
	b.entries[key] = e
	b.mu.Unlock()
}

func (b *Backend) stripe(key string) *sync.Mutex {
	return &b.stripes[stripeIndex(key)]
}

func stripeIndex(key string) int {
	h := fnv.New32a()
	h.Write([]byte(key))
	return int(h.Sum32() % 64)
}

// lock locks the stripes of keys in index order and returns the unlock.
func (b *Backend) lock(keys []string) func() {
	var indexes []int
	for _, key := range keys {
		indexes = append(indexes, stripeIndex(key))
	}
	slices.Sort(indexes)
	indexes = slices.Compact(indexes)
	for _, i := range indexes {
		b.stripes[i].Lock()
	}
	return func() {
		for _, i := range indexes {
			b.stripes[i].Unlock()
		}
	}
}

func recordKey(recordType, recordID string) string {
	return recordsPrefix + url.PathEscape(recordType) + "/" + url.PathEscape(recordID)
}
