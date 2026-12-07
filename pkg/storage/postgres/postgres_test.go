package postgres

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-set/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

// TestPutIfMatchVersionCoordinatesWithOrdinaryCreate forces an ordinary Put
// to hold an uncommitted insert while a conditional create (version 0)
// observes the key as absent. The conditional write must not silently
// overwrite the committed ordinary value.
func TestPutIfMatchVersionCoordinatesWithOrdinaryCreate(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	const recordType = "if-match-race-test"
	backend, blockedSessions, unlockGate := startGatedBackend(t, "INSERT", recordType)

	newRecord := func(value string) *databroker.Record {
		return &databroker.Record{
			Type: recordType,
			Id:   "1",
			Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{
				"value": protoutil.NewStructString(value),
			})),
		}
	}

	ordinaryDone := make(chan error, 1)
	go func() {
		_, err := backend.Put(ctx, []*databroker.Record{newRecord("ordinary")})
		ordinaryDone <- err
	}()
	require.Eventually(t, func() bool { return blockedSessions() >= 1 }, 10*time.Second, 10*time.Millisecond)

	conditionalDone := make(chan error, 1)
	go func() {
		// version 0: create only if absent
		_, err := backend.Put(ctx, []*databroker.Record{newRecord("conditional")}, storage.WithIfMatchVersion())
		conditionalDone <- err
	}()
	require.Eventually(t, func() bool { return blockedSessions() >= 2 }, 10*time.Second, 10*time.Millisecond)

	unlockGate()
	require.NoError(t, <-ordinaryDone)

	conditionalErr := <-conditionalDone
	if conditionalErr != nil {
		require.ErrorIs(t, conditionalErr, databroker.ErrRecordVersionMismatch)
	}

	record, err := backend.Get(ctx, recordType, "1")
	require.NoError(t, err)
	var value structpb.Value
	require.NoError(t, record.GetData().UnmarshalTo(&value))
	assert.Equal(t, "ordinary", value.GetStructValue().GetFields()["value"].GetStringValue(),
		"the committed ordinary value must not be overwritten by a create-if-absent")
}

// TestPutIfMatchVersionLosesToConcurrentDelete forces an ordinary delete to
// hold an uncommitted delete while a conditional update at the version last
// read waits on the same row. Once the delete commits, the conditional write
// must fail as a mismatch rather than re-create the record.
func TestPutIfMatchVersionLosesToConcurrentDelete(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	const recordType = "if-match-delete-race-test"
	backend, blockedSessions, unlockGate := startGatedBackend(t, "DELETE", recordType)

	records := []*databroker.Record{{Type: recordType, Id: "1", Data: protoutil.NewAnyString("v1")}}
	_, err := backend.Put(ctx, records)
	require.NoError(t, err)
	read := records[0].GetVersion()

	deleteDone := make(chan error, 1)
	go func() {
		_, err := backend.Put(ctx, []*databroker.Record{
			{Type: recordType, Id: "1", DeletedAt: timestamppb.Now()},
		})
		deleteDone <- err
	}()
	require.Eventually(t, func() bool { return blockedSessions() >= 1 }, 10*time.Second, 10*time.Millisecond)

	conditionalDone := make(chan error, 1)
	go func() {
		_, err := backend.Put(ctx, []*databroker.Record{
			{Type: recordType, Id: "1", Version: read, Data: protoutil.NewAnyString("v2")},
		}, storage.WithIfMatchVersion())
		conditionalDone <- err
	}()
	require.Eventually(t, func() bool { return blockedSessions() >= 2 }, 10*time.Second, 10*time.Millisecond)

	unlockGate()
	require.NoError(t, <-deleteDone)
	assert.ErrorIs(t, <-conditionalDone, databroker.ErrRecordVersionMismatch)

	_, err = backend.Get(ctx, recordType, "1")
	assert.ErrorIs(t, err, storage.ErrNotFound,
		"a conditional update that lost to a delete must not re-create the record")
}

// startGatedBackend starts a backend whose records table has an AFTER event
// ("INSERT" or "DELETE") trigger that parks every such write of recordType on
// a gate, keeping it uncommitted until unlockGate is called. blockedSessions
// counts the sessions waiting on a lock.
func startGatedBackend(t *testing.T, event, recordType string) (backend *Backend, blockedSessions func() int, unlockGate func()) {
	t.Helper()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	ctx := t.Context()
	backend = New(ctx, testutil.StartPostgres(t))
	t.Cleanup(func() { _ = backend.Close() })

	_, pool, err := backend.init(ctx)
	require.NoError(t, err)

	const gateKey int64 = 2147483000
	gate, err := pool.Acquire(ctx)
	require.NoError(t, err)
	// if a test fails before unlocking the gate, cancelling the test context
	// unparks the waiting writes and closing the backend drops the gate
	t.Cleanup(gate.Release)
	_, err = gate.Exec(ctx, `SELECT pg_advisory_lock($1)`, gateKey)
	require.NoError(t, err)
	unlockGate = sync.OnceFunc(func() {
		_, err := gate.Exec(ctx, `SELECT pg_advisory_unlock($1)`, gateKey)
		assert.NoError(t, err)
	})

	row := "NEW"
	if event == "DELETE" {
		row = "OLD"
	}
	_, err = pool.Exec(ctx, `
		CREATE FUNCTION `+schemaName+`.block_write()
		RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF `+row+`.type = '`+recordType+`' THEN
				PERFORM pg_advisory_xact_lock(`+strconv.FormatInt(gateKey, 10)+`);
			END IF;
			RETURN `+row+`;
		END $$;
		CREATE TRIGGER block_write
		AFTER `+event+` ON `+schemaName+`.`+recordsTableName+`
		FOR EACH ROW EXECUTE FUNCTION `+schemaName+`.block_write();
	`)
	require.NoError(t, err)

	blockedSessions = func() int {
		var count int
		err := pool.QueryRow(ctx, `
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'
		`).Scan(&count)
		require.NoError(t, err)
		return count
	}
	return backend, blockedSessions, unlockGate
}

// TestSyncSeesConcurrentWrites reproduces issue #7140: several writers put
// records at the same time while a reader syncs, like authorize does, from
// the last version it saw. Every record written must reach the reader.
func TestSyncSeesConcurrentWrites(t *testing.T) {
	t.Parallel()

	if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
		t.Skip("Github action can not run docker on MacOS")
	}

	ctx := t.Context()
	backend := New(ctx, testutil.StartPostgres(t))
	t.Cleanup(func() { _ = backend.Close() })

	serverVersion, _, cursor, err := backend.Versions(ctx)
	require.NoError(t, err)

	const writers, recordsPerWriter = 8, 50
	var writersDone sync.WaitGroup
	for w := range writers {
		writersDone.Go(func() {
			for i := range recordsPerWriter {
				_, err := backend.Put(ctx, []*databroker.Record{{
					Type: "example",
					Id:   fmt.Sprintf("%d-%d", w, i),
					Data: protoutil.NewAnyString("example"),
				}})
				assert.NoError(t, err)
			}
		})
	}
	done := make(chan struct{})
	go func() { writersDone.Wait(); close(done) }()

	seen := set.New[string](0)
	syncOnce := func() {
		for record, err := range backend.Sync(ctx, "example", serverVersion, cursor, false) {
			require.NoError(t, err)
			if record.GetType() == storage.ControlFrameRecordType {
				continue
			}
			seen.Insert(record.GetId())
			cursor = max(cursor, record.GetVersion())
		}
	}

	// sync over and over while the writes are happening, then once more
	// after they have all committed
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		syncOnce()
	}
	syncOnce()

	assert.Equal(t, writers*recordsPerWriter, seen.Size(), "the sync skipped records")
}
