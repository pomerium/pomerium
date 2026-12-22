package bucket

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/signal"
	"github.com/pomerium/pomerium/pkg/contextutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/storage"
)

// localStore is a Pebble-free in-memory indexed store implementing the local
// half of storage.Backend using storage.RecordCollection.
type localStore struct {
	mu                      sync.RWMutex
	closed                  bool
	serverVersion           uint64
	earliestRecordVersion   uint64
	latestRecordVersion     uint64
	checkpointServerVersion uint64
	checkpointRecordVersion uint64

	collections map[string]storage.RecordCollection
	options     map[string]*databroker.Options
	changes     []*databroker.Record // sorted by ascending Version

	onRecordChange *signal.Signal
	closeOnce      sync.Once
	closeCtx       context.Context
	closeCancel    context.CancelCauseFunc
	clearCtx       context.Context
	clearCancel    context.CancelCauseFunc
}

func newLocalStore() *localStore {
	closeCtx, closeCancel := context.WithCancelCause(context.Background())
	clearCtx, clearCancel := context.WithCancelCause(context.Background())
	return &localStore{
		serverVersion:  cryptutil.NewRandomUInt64(),
		collections:    make(map[string]storage.RecordCollection),
		options:        make(map[string]*databroker.Options),
		onRecordChange: signal.New(),
		closeCtx:       closeCtx,
		closeCancel:    closeCancel,
		clearCtx:       clearCtx,
		clearCancel:    clearCancel,
	}
}

func (s *localStore) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.closeCancel(context.Canceled)
	})
	return nil
}

func (s *localStore) collectionLocked(recordType string) storage.RecordCollection {
	c, ok := s.collections[recordType]
	if !ok {
		c = storage.NewRecordCollection()
		if opts, has := s.options[recordType]; has {
			c.SetOptions(opts)
		}
		s.collections[recordType] = c
	}
	return c
}

func (s *localStore) Get(_ context.Context, recordType, id string) (*databroker.Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, context.Canceled
	}
	c, ok := s.collections[recordType]
	if !ok {
		return nil, storage.ErrNotFound
	}
	rec, ok := c.Get(id)
	if !ok {
		return nil, storage.ErrNotFound
	}
	return rec, nil
}

// loadBatch bulk-loads records during cold-start snapshot ingestion without
// retaining redundant copies in the in-memory change log.
func (s *localStore) loadBatch(records []*databroker.Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := timestamppb.Now()
	for _, r := range records {
		rec := proto.CloneOf(r)
		s.latestRecordVersion++
		rec.Version = s.latestRecordVersion
		if rec.ModifiedAt == nil {
			rec.ModifiedAt = now
		}
		s.collectionLocked(rec.GetType()).Put(rec)
	}
	s.earliestRecordVersion = s.latestRecordVersion + 1
}

func (s *localStore) Put(ctx context.Context, records []*databroker.Record) (uint64, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, context.Canceled
	}
	now := timestamppb.Now()
	touched := make(map[string]struct{}, len(records))
	changed := false
	for i, r := range records {
		rec := proto.CloneOf(r)
		c := s.collectionLocked(rec.GetType())
		if rec.GetDeletedAt() != nil {
			if _, ok := c.Get(rec.GetId()); !ok {
				records[i] = rec
				continue
			}
		}
		s.latestRecordVersion++
		rec.Version = s.latestRecordVersion
		if rec.ModifiedAt == nil {
			rec.ModifiedAt = now
		}
		c.Put(rec)
		s.changes = append(s.changes, proto.CloneOf(rec))
		records[i] = rec
		touched[rec.GetType()] = struct{}{}
		changed = true
	}
	for rt := range touched {
		s.enforceCapacityLocked(rt, now)
	}
	sv := s.serverVersion
	s.mu.Unlock()

	if changed {
		s.onRecordChange.Broadcast(ctx)
	}
	return sv, nil
}

func (s *localStore) enforceCapacityLocked(recordType string, now *timestamppb.Timestamp) {
	opts, ok := s.options[recordType]
	if !ok || opts.Capacity == nil {
		return
	}
	c, ok := s.collections[recordType]
	if !ok {
		return
	}
	capLimit := int(opts.GetCapacity())
	for c.Len() > capLimit {
		oldest, ok := c.Oldest()
		if !ok {
			break
		}
		del := proto.CloneOf(oldest)
		s.latestRecordVersion++
		del.Version = s.latestRecordVersion
		del.ModifiedAt = now
		del.DeletedAt = now
		c.Put(del)
		s.changes = append(s.changes, del)
	}
}

func (s *localStore) Clean(ctx context.Context, options storage.CleanOptions) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return context.Canceled
	}
	now := time.Now()
	nowPB := timestamppb.New(now)
	anyDeleted := false

	for recordType, ttl := range options.RecordTTLs {
		if ttl <= 0 {
			continue
		}
		c, ok := s.collections[recordType]
		if !ok {
			continue
		}
		cutoff := now.Add(-ttl)
		for _, rec := range c.All() {
			if rec.GetModifiedAt().AsTime().Before(cutoff) {
				del := proto.CloneOf(rec)
				s.latestRecordVersion++
				del.Version = s.latestRecordVersion
				del.ModifiedAt = nowPB
				del.DeletedAt = nowPB
				c.Put(del)
				s.changes = append(s.changes, del)
				anyDeleted = true
			}
		}
	}

	if !options.RemoveRecordChangesBefore.IsZero() && len(s.changes) > 1 {
		cut := options.RemoveRecordChangesBefore
		// Keep at least the final change entry (matching file.Backend) so
		// earliestRecordVersion stays <= latestRecordVersion.
		keepFrom := 0
		for keepFrom < len(s.changes)-1 && s.changes[keepFrom].GetModifiedAt().AsTime().Before(cut) {
			keepFrom++
		}
		if keepFrom > 0 {
			s.earliestRecordVersion = max(s.earliestRecordVersion, s.changes[keepFrom-1].GetVersion()+1)
			s.changes = slices.Clone(s.changes[keepFrom:])
		}
	}
	s.mu.Unlock()

	if anyDeleted {
		s.onRecordChange.Broadcast(ctx)
	}
	return nil
}

func (s *localStore) Clear(_ context.Context) error {
	s.mu.Lock()
	s.serverVersion = cryptutil.NewRandomUInt64()
	s.earliestRecordVersion = 0
	s.latestRecordVersion = 0
	s.checkpointServerVersion = 0
	s.checkpointRecordVersion = 0
	clear(s.collections)
	clear(s.options)
	s.changes = nil
	oldCancel := s.clearCancel
	s.clearCtx, s.clearCancel = context.WithCancelCause(context.Background())
	s.mu.Unlock()
	oldCancel(storage.ErrInvalidServerVersion)
	return nil
}

func (s *localStore) Versions(_ context.Context) (serverVersion, earliestRecordVersion, latestRecordVersion uint64, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, 0, 0, context.Canceled
	}
	return s.serverVersion, s.earliestRecordVersion, s.latestRecordVersion, nil
}

func (s *localStore) GetCheckpoint(_ context.Context) (uint64, uint64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.checkpointServerVersion, s.checkpointRecordVersion, nil
}

func (s *localStore) SetCheckpoint(_ context.Context, serverVersion, recordVersion uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkpointServerVersion = serverVersion
	s.checkpointRecordVersion = recordVersion
	return nil
}

func (s *localStore) GetOptions(_ context.Context, recordType string) (*databroker.Options, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	opts, ok := s.options[recordType]
	if !ok {
		return nil, status.Error(codes.NotFound, "options not found")
	}
	return proto.CloneOf(opts), nil
}

func (s *localStore) SetOptions(ctx context.Context, recordType string, options *databroker.Options) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return context.Canceled
	}
	var next *databroker.Options
	if options != nil && !proto.Equal(options, new(databroker.Options)) {
		next = proto.CloneOf(options)
		s.options[recordType] = next
	} else {
		delete(s.options, recordType)
	}
	c := s.collectionLocked(recordType)
	c.SetOptions(next)
	beforeLen := len(s.changes)
	s.enforceCapacityLocked(recordType, timestamppb.Now())
	changed := len(s.changes) > beforeLen
	s.mu.Unlock()

	if changed {
		s.onRecordChange.Broadcast(ctx)
	}
	return nil
}

func (s *localStore) ListTypes(_ context.Context) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	types := make([]string, 0, len(s.collections))
	for rt, c := range s.collections {
		if c.Len() > 0 {
			types = append(types, rt)
		}
	}
	slices.Sort(types)
	return types, nil
}

func (s *localStore) SyncLatest(ctx context.Context, recordType string, filter storage.FilterExpression) (uint64, uint64, storage.RecordIterator, error) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return 0, 0, nil, context.Canceled
	}
	sv, rv := s.serverVersion, s.latestRecordVersion
	clearCtx := s.clearCtx
	var out []*databroker.Record
	if recordType != "" {
		if c, ok := s.collections[recordType]; ok {
			recs, err := c.List(filter)
			if err != nil && !errors.Is(err, storage.ErrNoSuchIndex) {
				s.mu.RUnlock()
				return 0, 0, nil, err
			}
			for _, r := range recs {
				out = append(out, proto.CloneOf(r))
			}
		} else if filter != nil {
			// Validate filter against an empty collection so unsupported operators still error.
			if _, err := storage.NewRecordCollection().List(filter); err != nil && !errors.Is(err, storage.ErrNoSuchIndex) {
				s.mu.RUnlock()
				return 0, 0, nil, err
			}
		}
	} else {
		types := slices.Sorted(maps.Keys(s.collections))
		for _, rt := range types {
			recs, err := s.collections[rt].List(filter)
			if err != nil && !errors.Is(err, storage.ErrNoSuchIndex) {
				s.mu.RUnlock()
				return 0, 0, nil, err
			}
			for _, r := range recs {
				out = append(out, proto.CloneOf(r))
			}
		}
	}
	s.mu.RUnlock()

	iterCtx, cancel := contextutil.Merge(ctx, s.closeCtx, clearCtx)
	return sv, rv, func(yield func(*databroker.Record, error) bool) {
		defer cancel(nil)
		for _, r := range out {
			if !yield(r, nil) {
				return
			}
			select {
			case <-iterCtx.Done():
				yield(nil, context.Cause(iterCtx))
				return
			default:
			}
		}
	}, nil
}

func (s *localStore) Sync(ctx context.Context, recordType string, serverVersion, afterRecordVersion uint64, wait bool) storage.RecordIterator {
	s.mu.RLock()
	clearCtx := s.clearCtx
	s.mu.RUnlock()
	ctx, cancel := contextutil.Merge(ctx, s.closeCtx, clearCtx)

	return func(yield func(*databroker.Record, error) bool) {
		defer cancel(nil)

		changed := s.onRecordChange.Bind()
		defer s.onRecordChange.Unbind(changed)

		s.mu.RLock()
		curSV := s.serverVersion
		earliest := s.earliestRecordVersion
		s.mu.RUnlock()

		var initErr error
		if serverVersion != curSV {
			initErr = storage.ErrInvalidServerVersion
		} else if earliest > 0 && afterRecordVersion < earliest-1 {
			initErr = storage.ErrInvalidRecordVersion
		}
		ctrl := storage.ControlFrameRecord()
		if !yield(&ctrl, initErr) || initErr != nil {
			return
		}

		for {
			s.mu.RLock()
			if s.serverVersion != serverVersion {
				s.mu.RUnlock()
				yield(nil, storage.ErrInvalidServerVersion)
				return
			}
			idx := sort.Search(len(s.changes), func(i int) bool {
				return s.changes[i].GetVersion() > afterRecordVersion
			})
			var batch []*databroker.Record
			for _, r := range s.changes[idx:] {
				if recordType == "" || r.GetType() == recordType {
					batch = append(batch, proto.CloneOf(r))
				}
			}
			s.mu.RUnlock()

			if len(batch) > 0 {
				for _, r := range batch {
					if !yield(r, nil) {
						return
					}
					afterRecordVersion = max(afterRecordVersion, r.GetVersion())
					select {
					case <-ctx.Done():
						yield(nil, context.Cause(ctx))
						return
					default:
					}
				}
				continue
			}

			if !wait {
				return
			}
			select {
			case <-ctx.Done():
				yield(nil, context.Cause(ctx))
				return
			case <-changed:
			}
		}
	}
}
