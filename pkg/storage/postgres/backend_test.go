package postgres

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/iterutil"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/storage/storagetest"
)

func TestBackend(t *testing.T) {
	t.Parallel()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	{
		dsn := testutil.StartPostgres(t)
		backend := New(t.Context(), dsn)
		t.Cleanup(func() { _ = backend.Close() })
		storagetest.TestBackend(t, backend)
	}

	{
		dsn := testutil.StartPostgres(t)
		backend := New(t.Context(), dsn)
		t.Cleanup(func() { _ = backend.Close() })
		t.Run("unknown type", func(t *testing.T) {
			_, pool, err := backend.init(t.Context())
			require.NoError(t, err)
			_, err = pool.Exec(t.Context(), `
				INSERT INTO `+schemaName+"."+recordsTableName+` (type, id, version, data)
				VALUES ('unknown', '1', 1000, '{"@type":"UNKNOWN","value":{}}')
			`)
			assert.NoError(t, err)

			_, err = backend.Get(t.Context(), "unknown", "1")
			assert.ErrorIs(t, err, storage.ErrNotFound)

			_, _, seq, err := backend.SyncLatest(t.Context(), "unknown", nil)
			if assert.NoError(t, err) {
				records, err := iterutil.CollectWithError(seq)
				assert.NoError(t, err)
				assert.Len(t, records, 1)
			}
		})
	}
}

func TestIndexing(t *testing.T) {
	t.Parallel()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	dsn := testutil.StartPostgres(t)
	backend := New(t.Context(), dsn)
	t.Cleanup(func() { _ = backend.Close() })
	storagetest.TestIndexing(t, backend, storagetest.WithPostgres())
}

func TestFilter(t *testing.T) {
	t.Parallel()
	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	dsn := testutil.StartPostgres(t)
	backend := New(t.Context(), dsn)
	defer backend.Close()
	storagetest.TestFilter(t, backend)
}

func TestSyncOldRecords(t *testing.T) {
	t.Parallel()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	dsn := testutil.StartPostgres(t)
	backend := New(t.Context(), dsn)
	defer backend.Close()
	storagetest.TestSyncOldRecords(t, backend)
}

func TestClear(t *testing.T) {
	t.Parallel()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	dsn := testutil.StartPostgres(t)
	backend := New(t.Context(), dsn)
	defer backend.Close()
	storagetest.TestClear(t, backend)
}

func BenchmarkPut(b *testing.B) {
	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		b.Skip("Github action can not run docker on MacOS")
	}

	dsn := testutil.StartPostgres(b)
	backend := New(b.Context(), dsn)
	b.Cleanup(func() { _ = backend.Close() })
	storagetest.BenchmarkPut(b, backend)
}

// A change that commits after a later-numbered one must still reach a reader that has already read the later one.
// Versions come from an identity column, assigned at insert, so without serializing the writes a reader of the changes
// after the latest version it has seen could move past a change still being committed, and never see it.
func TestSyncSeesChangesCommittedOutOfVersionOrder(t *testing.T) {
	t.Parallel()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	ctx := t.Context()
	dsn := testutil.StartPostgres(t)
	backend := New(ctx, dsn)
	t.Cleanup(func() { _ = backend.Close() })
	serverVersion, pool, err := backend.init(ctx)
	require.NoError(t, err)
	put := func(id string) error {
		_, err := backend.Put(ctx, []*databroker.Record{{Type: "example", Id: id, Data: protoutil.NewAnyString(id)}})
		return err
	}
	require.NoError(t, put("first"))

	// The reader, as the authorize service's synced copy reads: the changes after the latest version it has seen
	var seen sync.Map
	go func() {
		for record, err := range backend.Sync(ctx, "example", serverVersion, 0, true) {
			if err != nil {
				return
			}
			seen.Store(record.GetId(), true)
		}
	}()
	hasSeen := func(id string) func() bool {
		return func() bool { _, ok := seen.Load(id); return ok }
	}
	require.Eventually(t, hasSeen("first"), 10*time.Second, 10*time.Millisecond)

	// A slow writer: its change has taken its version, and its transaction is still open
	slow, err := beginRecordChanges(ctx, pool)
	require.NoError(t, err)
	t.Cleanup(func() { _ = slow.Rollback(context.Background()) })
	require.NoError(t, putRecordAndChange(ctx, slow, &databroker.Record{
		Type: "example", Id: "slow", Data: protoutil.NewAnyString("slow"), ModifiedAt: timestamppb.Now(),
	}, false))

	// A second writer meanwhile, given time to commit and be read if nothing holds it back
	fast := make(chan error, 1)
	go func() { fast <- put("fast") }()
	assert.Never(t, hasSeen("fast"), 500*time.Millisecond, 10*time.Millisecond,
		"a later change was readable while an earlier one was still being committed")

	require.NoError(t, slow.Commit(ctx))
	require.NoError(t, <-fast)
	assert.Eventually(t, hasSeen("slow"), 10*time.Second, 10*time.Millisecond, "the slow writer's change never reached the reader")
	assert.Eventually(t, hasSeen("fast"), 10*time.Second, 10*time.Millisecond)
}

// An unconditional delete takes the record changes lock before the record's row, as a patch does, so a delete and a
// patch of the same record can't deadlock: a delete that locked the row first would wait for the lock the patch holds
// while the patch waited for the row.
func TestDeleteTakesRecordChangesLockBeforeRow(t *testing.T) {
	t.Parallel()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	dsn := testutil.StartPostgres(t)
	backend := New(ctx, dsn)
	t.Cleanup(func() { _ = backend.Close() })
	_, pool, err := backend.init(ctx)
	require.NoError(t, err)
	_, err = backend.Put(ctx, []*databroker.Record{{Type: "example", Id: "session", Data: protoutil.NewAnyString("session")}})
	require.NoError(t, err)

	// A patch that has taken the lock and hasn't yet locked the record's row
	patch, err := beginRecordChanges(ctx, pool)
	require.NoError(t, err)
	t.Cleanup(func() { _ = patch.Rollback(context.Background()) })

	// The delete, waiting for the lock
	deleted := make(chan error, 1)
	go func() {
		_, err := backend.Put(ctx, []*databroker.Record{{Type: "example", Id: "session", DeletedAt: timestamppb.Now()}})
		deleted <- err
	}()
	require.Eventually(t, func() bool {
		var waiting int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted`).Scan(&waiting)
		return err == nil && waiting > 0
	}, 10*time.Second, 10*time.Millisecond, "the delete never waited for the lock")

	// The patch can still lock the row
	_, err = getRecord(ctx, patch, "example", "session", lockModeUpdate)
	require.NoError(t, err, "the delete locked the row before the lock")
	require.NoError(t, patch.Commit(ctx))
	require.NoError(t, <-deleted)
	_, err = backend.Get(ctx, "example", "session")
	assert.True(t, storage.IsNotFound(err), "the record was not deleted: %v", err)
}

// Concurrent puts, conditional puts, patches and deletes neither deadlock nor hide a change from a reader syncing
// meanwhile.
func TestConcurrentWritesReachSync(t *testing.T) {
	t.Parallel()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	dsn := testutil.StartPostgres(t)
	backend := New(ctx, dsn)
	t.Cleanup(func() { _ = backend.Close() })
	serverVersion, _, err := backend.init(ctx)
	require.NoError(t, err)

	const writers, writes, ids = 16, 40, 8
	record := func(id int, data string, version uint64) *databroker.Record {
		return &databroker.Record{
			Type: "example", Id: strconv.Itoa(id), Version: version, Data: protoutil.NewAnyString(data),
		}
	}

	// The reader: every change it sees, by version, as the authorize service's synced copy reads them
	seen := map[uint64]bool{}
	var seenMu sync.Mutex
	readerCtx, stopReader := context.WithCancel(ctx)
	readerDone := make(chan error, 1)
	go func() {
		for record, err := range backend.Sync(readerCtx, "example", serverVersion, 0, true) {
			if err != nil {
				readerDone <- err
				return
			}
			seenMu.Lock()
			seen[record.GetVersion()] = true
			seenMu.Unlock()
		}
		readerDone <- nil
	}()

	eg, egCtx := errgroup.WithContext(ctx)
	for w := range writers {
		eg.Go(func() error {
			for i := range writes {
				id := (w + i) % ids
				data := strconv.Itoa(w) + "-" + strconv.Itoa(i)
				switch i % 4 {
				case 0:
					if _, err := backend.Put(egCtx, []*databroker.Record{record(id, data, 0), record(id+ids, data, 0)}); err != nil {
						return err
					}
				case 1:
					// A conditional write of two records, in the opposite order to the other writers' next one
					current, err := backend.Get(egCtx, "example", strconv.Itoa(id))
					if storage.IsNotFound(err) {
						continue
					} else if err != nil {
						return err
					}
					other, err := backend.Get(egCtx, "example", strconv.Itoa(id+ids))
					if err != nil && !storage.IsNotFound(err) {
						return err
					}
					_, err = backend.Put(egCtx, []*databroker.Record{
						record(id+ids, data, other.GetVersion()), record(id, data, current.GetVersion()),
					}, storage.WithIfMatchVersion())
					if err != nil && !databroker.IsRecordVersionMismatch(err) {
						return err
					}
				case 2:
					if _, _, err := backend.Patch(egCtx, []*databroker.Record{record(id, data, 0)},
						&fieldmaskpb.FieldMask{Paths: []string{"value"}}); err != nil {
						return err
					}
				case 3:
					deleted := record(id, data, 0)
					deleted.DeletedAt = timestamppb.Now()
					if _, err := backend.Put(egCtx, []*databroker.Record{deleted}); err != nil {
						return err
					}
				}
			}
			return nil
		})
	}
	require.NoError(t, eg.Wait())

	// Every change committed, and the reader caught up with them all
	_, pool, err := backend.init(ctx)
	require.NoError(t, err)
	rows, err := pool.Query(ctx, `SELECT version FROM `+schemaName+`.`+recordChangesTableName+` WHERE type='example'`)
	require.NoError(t, err)
	committed, err := pgx.CollectRows(rows, pgx.RowTo[uint64])
	require.NoError(t, err)
	require.NotEmpty(t, committed)
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		seenMu.Lock()
		defer seenMu.Unlock()
		for _, version := range committed {
			assert.True(c, seen[version], "version %d not seen", version)
		}
	}, 10*time.Second, 50*time.Millisecond)
	stopReader()
	err = <-readerDone
	if err != nil && !errors.Is(err, context.Canceled) {
		require.NoError(t, err)
	}
}
