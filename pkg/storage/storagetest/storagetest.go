// Package storagetest contains test cases for use in verifying the behavior of
// a storage.Backend implementation.
package storagetest

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/registry"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/testproto"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/iterutil"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

// TestBackendPatch verifies the behavior of the backend Patch() method.
func testBackendPatch(t *testing.T, ctx context.Context, backend storage.Backend) { //nolint:revive
	mkRecord := func(s *session.Session) *databroker.Record {
		a, _ := anypb.New(s)
		return &databroker.Record{
			Type: a.TypeUrl,
			Id:   s.Id,
			Data: a,
		}
	}

	t.Run("not found", func(t *testing.T) {
		mask, err := fieldmaskpb.New(&session.Session{}, "oauth_token")
		require.NoError(t, err)

		s := &session.Session{Id: "session-id-that-does-not-exist"}

		_, updated, err := backend.Patch(ctx, []*databroker.Record{mkRecord(s)}, mask)
		require.NoError(t, err)
		assert.Empty(t, updated)
	})

	t.Run("basic", func(t *testing.T) {
		// Populate an initial set of session records.
		s1 := &session.Session{
			Id:         "session-1",
			IdToken:    &session.IDToken{Issuer: "issuer-1"},
			OauthToken: &session.OAuthToken{AccessToken: "access-token-1"},
		}
		s2 := &session.Session{
			Id:         "session-2",
			IdToken:    &session.IDToken{Issuer: "issuer-2"},
			OauthToken: &session.OAuthToken{AccessToken: "access-token-2"},
		}
		s3 := &session.Session{
			Id:         "session-3",
			IdToken:    &session.IDToken{Issuer: "issuer-3"},
			OauthToken: &session.OAuthToken{AccessToken: "access-token-3"},
		}
		initial := []*databroker.Record{mkRecord(s1), mkRecord(s2), mkRecord(s3)}

		_, err := backend.Put(ctx, initial)
		require.NoError(t, err)

		// Now patch just the oauth_token field.
		u1 := &session.Session{
			Id:         "session-1",
			OauthToken: &session.OAuthToken{AccessToken: "access-token-1-new"},
		}
		u2 := &session.Session{
			Id:         "session-4-does-not-exist",
			OauthToken: &session.OAuthToken{AccessToken: "access-token-4-new"},
		}
		u3 := &session.Session{
			Id:         "session-3",
			OauthToken: &session.OAuthToken{AccessToken: "access-token-3-new"},
		}

		mask, _ := fieldmaskpb.New(&session.Session{}, "oauth_token")

		_, updated, err := backend.Patch(
			ctx, []*databroker.Record{mkRecord(u1), mkRecord(u2), mkRecord(u3)}, mask)
		require.NoError(t, err)

		// The OAuthToken message should be updated but the IDToken message should
		// be unchanged, as it was not included in the field mask. The results
		// should indicate that only two records were updated (one did not exist).
		assert.Equal(t, 2, len(updated))
		assert.Greater(t, updated[0].Version, initial[0].Version)
		assert.Greater(t, updated[1].Version, initial[2].Version)
		testutil.AssertProtoJSONEqual(t, `{
			"@type": "type.googleapis.com/session.Session",
			"id": "session-1",
			"idToken": {
				"issuer": "issuer-1"
			},
			"oauthToken": {
				"accessToken": "access-token-1-new"
			}
		}`, updated[0].Data)
		testutil.AssertProtoJSONEqual(t, `{
			"@type": "type.googleapis.com/session.Session",
			"id": "session-3",
			"idToken": {
				"issuer": "issuer-3"
			},
			"oauthToken": {
				"accessToken": "access-token-3-new"
			}
		}`, updated[1].Data)

		// Verify that the updates will indeed be seen by a subsequent Get().
		// Note: first truncate the modified_at timestamps to 1 µs precision, as
		// that is the maximum precision supported by Postgres.
		r1, _ := backend.Get(ctx, "type.googleapis.com/session.Session", "session-1")
		truncateTimestamps(updated[0].ModifiedAt, r1.ModifiedAt)
		testutil.AssertProtoEqual(t, updated[0], r1)
		r3, _ := backend.Get(ctx, "type.googleapis.com/session.Session", "session-3")
		truncateTimestamps(updated[1].ModifiedAt, r3.ModifiedAt)
		testutil.AssertProtoEqual(t, updated[1], r3)
	})

	t.Run("concurrent", func(t *testing.T) {
		if n := runtime.GOMAXPROCS(0); n < 2 {
			t.Skipf("skipping concurrent test (GOMAXPROCS = %d)", n)
		}

		rs1 := make([]*databroker.Record, 1)
		rs2 := make([]*databroker.Record, 1)

		s1 := session.Session{Id: "concurrent", OauthToken: &session.OAuthToken{}}
		s2 := session.Session{Id: "concurrent", OauthToken: &session.OAuthToken{}}

		// Store an initial version of a session record.
		rs1[0] = mkRecord(&s1)
		_, err := backend.Put(ctx, rs1)
		require.NoError(t, err)

		fmAccessToken, err := fieldmaskpb.New(&session.Session{}, "oauth_token.access_token")
		require.NoError(t, err)
		fmRefreshToken, err := fieldmaskpb.New(&session.Session{}, "oauth_token.refresh_token")
		require.NoError(t, err)

		var wg sync.WaitGroup

		// Repeatedly make Patch calls to update the session from two separate
		// goroutines (one updating just the access token, the other updating
		// just the refresh token.) Verify that no updates are lost.
		for i := range 100 {
			access := fmt.Sprintf("access-%d", i)
			s1.OauthToken.AccessToken = access
			rs1[0] = mkRecord(&s1)

			refresh := fmt.Sprintf("refresh-%d", i)
			s2.OauthToken.RefreshToken = refresh
			rs2[0] = mkRecord(&s2)

			wg.Add(2)
			go func() {
				_, _, _ = backend.Patch(ctx, rs1, fmAccessToken)
				wg.Done()
			}()
			go func() {
				_, _, _ = backend.Patch(ctx, rs2, fmRefreshToken)
				wg.Done()
			}()
			wg.Wait()

			r, err := backend.Get(ctx, "type.googleapis.com/session.Session", "concurrent")
			require.NoError(t, err)
			data, err := r.Data.UnmarshalNew()
			require.NoError(t, err)
			s := data.(*session.Session)
			require.Equal(t, access, s.OauthToken.AccessToken)
			require.Equal(t, refresh, s.OauthToken.RefreshToken)
		}
	})
}

func TestBackend(t *testing.T, backend storage.Backend) {
	t.Helper()

	ctx := t.Context()

	t.Run("get missing record", func(t *testing.T) {
		record, err := backend.Get(ctx, "TYPE", "abcd")
		require.Error(t, err)
		assert.Nil(t, record)
	})

	t.Run("put", func(t *testing.T) {
		serverVersion, err := backend.Put(ctx, []*databroker.Record{
			{Type: "test-1", Id: "r1", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{
				"k1": protoutil.NewStructString("v1"),
			}))},
			{Type: "test-1", Id: "r2", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{
				"k2": protoutil.NewStructString("v2"),
			}))},
		})
		assert.NotEqual(t, 0, serverVersion)
		assert.NoError(t, err)
	})

	t.Run("delete", func(t *testing.T) {
		serverVersion, err := backend.Put(ctx, []*databroker.Record{{
			Type:      "test-1",
			Id:        "r3",
			DeletedAt: timestamppb.Now(),
		}})
		assert.NotEqual(t, 0, serverVersion)
		assert.NoError(t, err)

		seq := backend.Sync(ctx, "test-1", serverVersion, 0, false)
		records, err := iterutil.CollectWithError(seq)
		require.NoError(t, err)
		assert.NotEmpty(t, records)
	})

	t.Run("put if match version", func(t *testing.T) {
		testPutIfMatchVersion(ctx, t, backend)
	})

	t.Run("capacity", func(t *testing.T) {
		err := backend.SetOptions(ctx, "capacity-test", &databroker.Options{
			Capacity: proto.Uint64(3),
		})
		require.NoError(t, err)

		for i := range 10 {
			_, err = backend.Put(ctx, []*databroker.Record{{
				Type: "capacity-test",
				Id:   fmt.Sprint(i),
				Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{})),
			}})
			require.NoError(t, err)
		}

		_, _, seq, err := backend.SyncLatest(ctx, "capacity-test", nil)
		require.NoError(t, err)

		records, err := iterutil.CollectWithError(seq)
		require.NoError(t, err)
		assert.Len(t, records, 3)

		var ids []string
		for _, r := range records {
			ids = append(ids, r.GetId())
		}
		assert.Equal(t, []string{"7", "8", "9"}, ids, "should contain recent records")
	})

	t.Run("lease", func(t *testing.T) {
		metadata := &structpb.Struct{Fields: map[string]*structpb.Value{
			"key": structpb.NewStringValue("value"),
		}}

		acquired, err := backend.Lease(ctx, "lease-test", "client-1", time.Hour, metadata)
		assert.NoError(t, err)
		assert.True(t, acquired)

		acquired, err = backend.Lease(ctx, "lease-test", "client-2", time.Hour, metadata)
		assert.NoError(t, err)
		assert.False(t, acquired)

		// renew, passing nil to make sure metadata is preserved
		acquired, err = backend.Lease(ctx, "lease-test", "client-1", time.Hour, nil)
		assert.NoError(t, err)
		assert.True(t, acquired)

		leases, err := backend.ListLeases(ctx)
		assert.NoError(t, err)
		if assert.Len(t, leases, 1) {
			assert.NotNil(t, leases[0].ExpiresAt)
			assert.NotEmpty(t, leases[0].Id)
			assert.Empty(t, cmp.Diff(metadata, leases[0].Metadata, protocmp.Transform()))
			assert.Equal(t, "lease-test", leases[0].Name)
		}

		// release
		acquired, err = backend.Lease(ctx, "lease-test", "client-1", -1, nil)
		assert.NoError(t, err)
		assert.True(t, acquired)

		// acquire with client 2
		acquired, err = backend.Lease(ctx, "lease-test", "client-2", time.Hour, nil)
		assert.NoError(t, err)
		assert.True(t, acquired)

		leases, err = backend.ListLeases(ctx)
		assert.NoError(t, err)
		if assert.Len(t, leases, 1) {
			assert.NotNil(t, leases[0].ExpiresAt)
			assert.NotEmpty(t, leases[0].Id)
			assert.NotEmpty(t, cmp.Diff(metadata, leases[0].Metadata, protocmp.Transform()),
				"should not preserve metadata when the lease changes")
			assert.Equal(t, "lease-test", leases[0].Name)
		}
	})

	t.Run("latest", func(t *testing.T) {
		for i := range 100 {
			_, err := backend.Put(ctx, []*databroker.Record{{
				Type: "latest-test",
				Id:   fmt.Sprint(i),
				Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{})),
			}})
			require.NoError(t, err)
		}

		_, _, seq, err := backend.SyncLatest(ctx, "latest-test", nil)
		require.NoError(t, err)

		count := map[string]int{}

		for record, err := range seq {
			assert.NoError(t, err)
			count[record.GetId()]++
		}
		assert.NoError(t, err)

		for i := range 100 {
			assert.Equal(t, 1, count[fmt.Sprint(i)])
		}
	})

	t.Run("changed", func(t *testing.T) {
		ctx, clearTimeout := context.WithTimeout(ctx, 5*time.Second)
		defer clearTimeout()

		serverVersion, recordVersion, seq, err := backend.SyncLatest(ctx, "sync-test", nil)
		require.NoError(t, err)
		_, _ = iterutil.CollectWithError(seq)

		seq = backend.Sync(ctx, "", serverVersion, recordVersion, true)
		next, stop := iter.Pull2(seq)
		defer stop()

		n := 10

		// The sync can deliver the last record before its Put returns, so wait for
		// the writer before the deferred clearTimeout cancels the context.
		var wg sync.WaitGroup
		defer wg.Wait()
		wg.Go(func() {
			for i := range n {
				_, err := backend.Put(ctx, []*databroker.Record{{
					Type: "sync-test",
					Id:   fmt.Sprint(i),
					Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{})),
				}})
				assert.NoError(t, err)
				time.Sleep(50 * time.Millisecond)
			}
		})

		for i := range n + 1 {
			record, err, valid := next()
			assert.NoError(t, err)
			if record.Type == storage.ControlFrameRecordType {
				continue
			}
			if assert.True(t, valid) {
				assert.Equal(t, fmt.Sprint(i-1), record.GetId())
				assert.Equal(t, "sync-test", record.GetType())
			} else {
				break
			}
		}
	})

	t.Run("list types", func(t *testing.T) {
		types, err := backend.ListTypes(ctx)
		assert.NoError(t, err)
		assert.Equal(t, []string{"capacity-test", "if-match-version-test", "latest-test", "sync-test", "test-1"}, types)
	})

	t.Run("patch", func(t *testing.T) {
		testBackendPatch(t, ctx, backend)
	})

	t.Run("get record", func(t *testing.T) {
		data := new(anypb.Any)
		serverVersion, err := backend.Put(ctx, []*databroker.Record{
			{
				Type: "TYPE",
				Id:   "a",
				Data: data,
			},
			{
				Type: "TYPE",
				Id:   "b",
				Data: data,
			},
			{
				Type: "TYPE",
				Id:   "c",
				Data: data,
			},
		})
		assert.NoError(t, err)
		assert.NotZero(t, serverVersion)
		for _, id := range []string{"a", "b", "c"} {
			record, err := backend.Get(ctx, "TYPE", id)
			require.NoError(t, err)
			if assert.NotNil(t, record) {
				assert.Empty(t, cmp.Diff(data, record.Data, protocmp.Transform()))
				assert.Nil(t, record.DeletedAt)
				assert.Equal(t, id, record.Id)
				assert.NotNil(t, record.ModifiedAt)
				assert.Equal(t, "TYPE", record.Type)
			}
		}
	})

	t.Run("concurrency", func(t *testing.T) {
		eg, ctx := errgroup.WithContext(t.Context())
		eg.Go(func() error {
			for i := range 1000 {
				_, _ = backend.Get(ctx, "", fmt.Sprint(i))
			}
			return nil
		})
		eg.Go(func() error {
			for i := range 1000 {
				_, _ = backend.Put(ctx, []*databroker.Record{{
					Id: fmt.Sprint(i),
				}})
			}
			return nil
		})
		assert.NoError(t, eg.Wait())
	})

	t.Run("list types concurrent", func(t *testing.T) {
		ctx := t.Context()
		for i := range 10 {
			t := fmt.Sprintf("Type-%02d", i)
			go func() {
				_, _ = backend.Put(ctx, []*databroker.Record{{
					Id:   "1",
					Type: t,
				}})
			}()
			go func() {
				_, _ = backend.ListTypes(ctx)
			}()
		}
	})

	t.Run("versions", func(t *testing.T) {
		serverVersion, _, latestRecordVersion, err := backend.Versions(ctx)
		require.NoError(t, err)

		assert.NotZero(t, serverVersion)
		assert.NotZero(t, latestRecordVersion)
	})

	t.Run("options", func(t *testing.T) {
		typ := "not-a-real-type"
		options, err := backend.GetOptions(t.Context(), typ)
		assert.Error(t, err)
		assert.Nil(t, options)
		st, ok := status.FromError(err)
		assert.True(t, ok)
		assert.Equal(t, codes.NotFound, st.Code())

		optsTc := []*databroker.Options{
			{
				Capacity: proto.Uint64(1),
			},
			{
				Capacity: proto.Uint64(2),
			},
			{
				Capacity:        proto.Uint64(2),
				IndexableFields: []string{"foo"},
			},
			{
				Capacity:        proto.Uint64(2),
				IndexableFields: []string{"foo", "bar"},
			},
			{
				Capacity:        nil,
				IndexableFields: []string{"foo", "bar"},
			},
			{
				Capacity:        nil,
				IndexableFields: []string{"bar"},
			},
			{
				Capacity: proto.Uint64(100),
				Ttl:      durationpb.New(15 * time.Minute),
			},
			{
				Ttl: durationpb.New(time.Hour),
			},
			{
				Capacity:        proto.Uint64(50),
				IndexableFields: []string{"bar"},
				Ttl:             durationpb.New(30 * time.Second),
			},
		}

		for idx, tc := range optsTc {
			assert.NoError(t, backend.SetOptions(t.Context(), typ, tc), fmt.Sprintf("testcase %d failed", idx))

			got, err := backend.GetOptions(t.Context(), typ)
			assert.NoError(t, err, fmt.Sprintf("testcase %d failed", idx))
			assert.Empty(t, cmp.Diff(tc, got, protocmp.Transform()))
		}

		assert.NoError(t, backend.SetOptions(t.Context(), typ, &databroker.Options{}))

		got, err := backend.GetOptions(t.Context(), typ)
		assert.Error(t, err)
		assert.Nil(t, got)
		st, ok = status.FromError(err)
		assert.True(t, ok)
		assert.Equal(t, codes.NotFound, st.Code())
	})

	t.Run("ttl expiry", func(t *testing.T) {
		ttlType := "ttl-test"

		// Set a very short TTL
		err := backend.SetOptions(ctx, ttlType, &databroker.Options{
			Ttl: durationpb.New(time.Millisecond),
		})
		require.NoError(t, err)

		// Put some records
		_, err = backend.Put(ctx, []*databroker.Record{
			{Type: ttlType, Id: "r1", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{}))},
			{Type: ttlType, Id: "r2", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{}))},
			{Type: ttlType, Id: "r3", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{}))},
		})
		require.NoError(t, err)

		// Wait for records to expire
		time.Sleep(10 * time.Millisecond)

		// Clean with TTL
		opts, err := backend.GetOptions(ctx, ttlType)
		require.NoError(t, err)
		err = backend.Clean(ctx, storage.CleanOptions{
			RemoveRecordChangesBefore: time.Now().Add(-time.Hour),
			RecordTTLs:                map[string]time.Duration{ttlType: opts.GetTtl().AsDuration()},
		})
		require.NoError(t, err)

		// Verify records are deleted
		_, _, seq, err := backend.SyncLatest(ctx, ttlType, nil)
		require.NoError(t, err)
		records, err := iterutil.CollectWithError(seq)
		require.NoError(t, err)
		assert.Empty(t, records, "expired records should be deleted")
	})

	t.Run("no ttl no expiry", func(t *testing.T) {
		noTTLType := "no-ttl-test"

		_, err := backend.Put(ctx, []*databroker.Record{
			{Type: noTTLType, Id: "r1", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{}))},
		})
		require.NoError(t, err)

		// Clean without any TTL for this type
		err = backend.Clean(ctx, storage.CleanOptions{
			RemoveRecordChangesBefore: time.Now().Add(-time.Hour),
		})
		require.NoError(t, err)

		// Verify the record still exists
		record, err := backend.Get(ctx, noTTLType, "r1")
		require.NoError(t, err)
		assert.NotNil(t, record)
	})

	t.Run("record update resets ttl clock", func(t *testing.T) {
		resetType := "ttl-reset-test"

		err := backend.SetOptions(ctx, resetType, &databroker.Options{
			Ttl: durationpb.New(50 * time.Millisecond),
		})
		require.NoError(t, err)

		// Put a record
		_, err = backend.Put(ctx, []*databroker.Record{
			{Type: resetType, Id: "r1", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{
				"v": protoutil.NewStructString("1"),
			}))},
		})
		require.NoError(t, err)

		// Wait for some of the TTL to elapse
		time.Sleep(30 * time.Millisecond)

		// Update the record (resets modified_at)
		_, err = backend.Put(ctx, []*databroker.Record{
			{Type: resetType, Id: "r1", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{
				"v": protoutil.NewStructString("2"),
			}))},
		})
		require.NoError(t, err)

		// Wait a bit more - less than TTL from update, but more than TTL from original put
		time.Sleep(30 * time.Millisecond)

		// Clean
		err = backend.Clean(ctx, storage.CleanOptions{
			RemoveRecordChangesBefore: time.Now().Add(-time.Hour),
			RecordTTLs:                map[string]time.Duration{resetType: 50 * time.Millisecond},
		})
		require.NoError(t, err)

		// Record should still exist because it was updated
		record, err := backend.Get(ctx, resetType, "r1")
		require.NoError(t, err)
		assert.NotNil(t, record)
	})

	t.Run("ttl with capacity", func(t *testing.T) {
		bothType := "ttl-capacity-test"

		err := backend.SetOptions(ctx, bothType, &databroker.Options{
			Capacity: proto.Uint64(5),
			Ttl:      durationpb.New(time.Millisecond),
		})
		require.NoError(t, err)

		// Put records (capacity enforced on Put)
		for i := range 10 {
			_, err = backend.Put(ctx, []*databroker.Record{
				{Type: bothType, Id: fmt.Sprint(i), Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{}))},
			})
			require.NoError(t, err)
		}

		// Capacity should have limited to 5
		_, _, seq, err := backend.SyncLatest(ctx, bothType, nil)
		require.NoError(t, err)
		records, err := iterutil.CollectWithError(seq)
		require.NoError(t, err)
		assert.Len(t, records, 5)

		// Wait for TTL to expire
		time.Sleep(10 * time.Millisecond)

		// Clean with TTL
		err = backend.Clean(ctx, storage.CleanOptions{
			RemoveRecordChangesBefore: time.Now().Add(-time.Hour),
			RecordTTLs:                map[string]time.Duration{bothType: time.Millisecond},
		})
		require.NoError(t, err)

		// All records should now be expired
		_, _, seq, err = backend.SyncLatest(ctx, bothType, nil)
		require.NoError(t, err)
		records, err = iterutil.CollectWithError(seq)
		require.NoError(t, err)
		assert.Empty(t, records, "all records should be expired by TTL")
	})

	t.Run("ttl sync tombstones", func(t *testing.T) {
		ctx, clearTimeout := context.WithTimeout(ctx, 5*time.Second)
		defer clearTimeout()

		syncType := "ttl-sync-test"

		err := backend.SetOptions(ctx, syncType, &databroker.Options{
			Ttl: durationpb.New(time.Millisecond),
		})
		require.NoError(t, err)

		// Put records
		_, err = backend.Put(ctx, []*databroker.Record{
			{Type: syncType, Id: "s1", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{}))},
			{Type: syncType, Id: "s2", Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{}))},
		})
		require.NoError(t, err)

		// Start a sync stream from current position with wait=true
		serverVersion, recordVersion, seq, err := backend.SyncLatest(ctx, syncType, nil)
		require.NoError(t, err)
		_, _ = iterutil.CollectWithError(seq)

		syncSeq := backend.Sync(ctx, syncType, serverVersion, recordVersion, true)
		next, stop := iter.Pull2(syncSeq)
		defer stop()

		// Wait for records to expire, then clean
		time.Sleep(10 * time.Millisecond)
		err = backend.Clean(ctx, storage.CleanOptions{
			RemoveRecordChangesBefore: time.Now().Add(-time.Hour),
			RecordTTLs:                map[string]time.Duration{syncType: time.Millisecond},
		})
		require.NoError(t, err)

		// Sync stream should receive tombstone records with DeletedAt set
		var tombstones []*databroker.Record
		for range 10 {
			record, err, valid := next()
			if !valid {
				break
			}
			require.NoError(t, err)
			if record.Type == storage.ControlFrameRecordType {
				continue
			}
			if record.GetDeletedAt() != nil {
				tombstones = append(tombstones, record)
			}
			if len(tombstones) == 2 {
				break
			}
		}

		assert.Len(t, tombstones, 2, "sync stream should receive deletion tombstones for TTL-expired records")
		tombstoneIDs := map[string]bool{}
		for _, r := range tombstones {
			tombstoneIDs[r.GetId()] = true
			assert.NotNil(t, r.GetDeletedAt(), "tombstone should have DeletedAt set")
		}
		assert.True(t, tombstoneIDs["s1"], "should see tombstone for s1")
		assert.True(t, tombstoneIDs["s2"], "should see tombstone for s2")
	})

	t.Run("close", func(t *testing.T) {
		t.Run("by context", func(t *testing.T) {
			ctx, cancel := context.WithCancel(ctx)

			serverVersion, recordVersion, seq, err := backend.SyncLatest(ctx, "", nil)
			require.NoError(t, err)
			_, err = iterutil.CollectWithError(seq)
			require.NoError(t, err)

			seq = backend.Sync(ctx, "", serverVersion, recordVersion, true)
			cancel()

			records, err := iterutil.CollectWithError(seq)
			assert.Len(t, records, 0)
			assert.ErrorIs(t, err, context.Canceled)
		})
		t.Run("by backend", func(t *testing.T) {
			serverVersion, recordVersion, seq, err := backend.SyncLatest(ctx, "", nil)
			require.NoError(t, err)
			_, err = iterutil.CollectWithError(seq)
			require.NoError(t, err)

			seq = backend.Sync(ctx, "", serverVersion, recordVersion, true)
			require.NoError(t, backend.Close())

			records, err := iterutil.CollectWithError(seq)
			assert.Len(t, records, 0)
			assert.ErrorIs(t, err, context.Canceled)
		})
	})
}

type IndexTestOptions struct {
	isPostgres bool
}

type IndexTestOption func(*IndexTestOptions)

func (o *IndexTestOptions) Apply(opts ...IndexTestOption) {
	for _, opt := range opts {
		opt(o)
	}
}

func WithPostgres() IndexTestOption {
	return func(o *IndexTestOptions) {
		o.isPostgres = true
	}
}

func TestIndexing(t *testing.T, backend storage.Backend, opts ...IndexTestOption) {
	t.Helper()

	options := &IndexTestOptions{
		isPostgres: false,
	}
	options.Apply(opts...)

	t.Run("update index on same key", func(t *testing.T) {
		typeURL := grpcutil.GetTypeURL(new(testproto.Test))
		require.NoError(t, backend.SetOptions(
			t.Context(),
			typeURL,
			&databroker.Options{
				IndexableFields: []string{
					"string_field",
				},
			},
		))

		rec1 := &databroker.Record{Id: "t1", Type: typeURL, Data: protoutil.NewAny(
			&testproto.Test{StringField: "same", ProtoField: &testproto.EmbeddedMessage{AnotherStringField: "ss1"}},
		)}
		updatedRec1 := &databroker.Record{Id: "t1", Type: typeURL, Data: protoutil.NewAny(
			&testproto.Test{StringField: "diff"},
		)}
		_, err := backend.Put(t.Context(), []*databroker.Record{
			rec1,
		})
		require.NoError(t, err)

		syncLatest := func(recordType string, filter storage.FilterExpression) [][2]string {
			_, _, seq, err := backend.SyncLatest(t.Context(), recordType, filter)
			require.NoError(t, err)
			records, err := iterutil.CollectWithError(seq)
			require.NoError(t, err)
			refs := make([][2]string, len(records))
			for i, record := range records {
				refs[i] = [2]string{record.Type, record.Id}
			}
			return refs
		}

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t1"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "same")))

		require.NoError(t, err)
		_, err = backend.Put(t.Context(), []*databroker.Record{
			updatedRec1,
		})
		require.NoError(t, err)

		assert.ElementsMatch(t, [][2]string{}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "same")))

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t1"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "diff")))
	})

	t.Run("indexing should work across record deletes", func(t *testing.T) {
		typeURL := grpcutil.GetTypeURL(new(testproto.Test))
		require.NoError(t, backend.SetOptions(
			t.Context(),
			typeURL,
			&databroker.Options{
				IndexableFields: []string{
					"string_field",
				},
			},
		))

		rec1 := &databroker.Record{Id: "t1", Type: typeURL, Data: protoutil.NewAny(
			&testproto.Test{StringField: "same", ProtoField: &testproto.EmbeddedMessage{AnotherStringField: "ss1"}},
		)}
		rec2 := &databroker.Record{Id: "t2", Type: typeURL, Data: protoutil.NewAny(
			&testproto.Test{StringField: "same"},
		)}
		_, err := backend.Put(t.Context(), []*databroker.Record{
			rec1,
		})
		require.NoError(t, err)

		syncLatest := func(recordType string, filter storage.FilterExpression) [][2]string {
			_, _, seq, err := backend.SyncLatest(t.Context(), recordType, filter)
			require.NoError(t, err)
			records, err := iterutil.CollectWithError(seq)
			require.NoError(t, err)
			refs := make([][2]string, len(records))
			for i, record := range records {
				refs[i] = [2]string{record.Type, record.Id}
			}
			return refs
		}

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t1"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "same")))

		rec1.DeletedAt = timestamppb.Now()
		// this would be unexpected, but means the indexable fields
		// cannot udpate/recreate/clean up based on the incoming record
		rec1.Data = nil
		_, err = backend.Put(t.Context(), []*databroker.Record{
			rec1,
		})
		require.NoError(t, err)

		assert.ElementsMatch(t, [][2]string{}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "same")))

		_, err = backend.Put(t.Context(), []*databroker.Record{
			rec2,
		})
		require.NoError(t, err)

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t2"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "same")))
	})

	t.Run("non-nested field indexing", func(t *testing.T) {
		sessionType := grpcutil.GetTypeURL(new(session.Session))
		all := []*databroker.Record{
			{Id: "s1", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u1"})},
			{Id: "s2", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u1"})},
			{Id: "s3", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u2"})},
			{Id: "s4", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u2"})},
			{Id: "s5", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u2"})},
			{Id: "s6", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u2"})},
			{Id: "s7", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u3"})},
			{Id: "s8", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u3"})},
			{Id: "s9", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u3"})},
			{Id: "s10", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u3"})},
			{Id: "s11", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u4"})},
		}
		_, err := backend.Put(t.Context(), all)
		require.NoError(t, err)
		require.NoError(t, backend.SetOptions(t.Context(), sessionType, &databroker.Options{
			IndexableFields: []string{"user_id"},
		}))

		syncLatest := func(recordType string, filter storage.FilterExpression) [][2]string {
			_, _, seq, err := backend.SyncLatest(t.Context(), recordType, filter)
			require.NoError(t, err)
			records, err := iterutil.CollectWithError(seq)
			require.NoError(t, err)
			refs := make([][2]string, len(records))
			for i, record := range records {
				refs[i] = [2]string{record.Type, record.Id}
			}
			return refs
		}

		assert.ElementsMatch(
			t,
			[][2]string{
				{sessionType, "s1"},
				{sessionType, "s2"},
			},
			syncLatest(sessionType, storage.MustEqualsFilterExpression("user_id", "u1")),
		)

		assert.ElementsMatch(
			t,
			[][2]string{
				{sessionType, "s3"},
				{sessionType, "s4"},
				{sessionType, "s5"},
				{sessionType, "s6"},
			},
			syncLatest(sessionType, storage.MustEqualsFilterExpression("user_id", "u2")),
		)
		assert.ElementsMatch(
			t,
			[][2]string{
				{sessionType, "s7"},
				{sessionType, "s8"},
				{sessionType, "s9"},
				{sessionType, "s10"},
			},
			syncLatest(sessionType, storage.MustEqualsFilterExpression("user_id", "u3")),
		)

		// check non-indexed lookups result in error
		_, _, seq, err := backend.SyncLatest(t.Context(), sessionType, storage.MustEqualsFilterExpression("version", ""))
		assert.NoError(t, err)

		recs, err := iterutil.CollectWithError(seq)
		assert.NoError(t, err)
		assert.Equal(t, 0, len(recs))

		// set bad index, should not error when creating / updating / deleting
		assert.NoError(t, backend.SetOptions(t.Context(), sessionType, &databroker.Options{
			IndexableFields: []string{"no_such_field"},
		}))

		// check that index by user_id no longer valid
		if !options.isPostgres {
			assert.ElementsMatch(
				t,
				[][2]string{},
				syncLatest(sessionType, storage.MustEqualsFilterExpression("user_id", "u3")),
			)
		}

		_, err = backend.Put(t.Context(), []*databroker.Record{
			{Id: "s12", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u4"})},
		})
		require.NoError(t, err)

		_, err = backend.Put(t.Context(), []*databroker.Record{
			{Id: "s12", Type: sessionType, Data: protoutil.NewAny(&session.Session{UserId: "u5"})},
		})
		require.NoError(t, err)

		_, err = backend.Put(t.Context(), []*databroker.Record{
			{Id: "s12", Type: sessionType, DeletedAt: timestamppb.Now(), Data: protoutil.NewAny(&session.Session{UserId: "u5"})},
		})
		require.NoError(t, err)
	})

	t.Run("reindex (with nested fields)", func(t *testing.T) {
		typeURL := grpcutil.GetTypeURL(new(testproto.Test))
		require.NoError(t, backend.SetOptions(
			t.Context(),
			typeURL,
			&databroker.Options{
				IndexableFields: []string{
					"string_field",
				},
			},
		))
		all := []*databroker.Record{
			{Id: "t1", Type: typeURL, Data: protoutil.NewAny(&testproto.Test{StringField: "s1", ProtoField: &testproto.EmbeddedMessage{AnotherStringField: "ss1"}})},
			{Id: "t2", Type: typeURL, Data: protoutil.NewAny(&testproto.Test{StringField: "s1", ProtoField: &testproto.EmbeddedMessage{AnotherStringField: "ss2"}})},
			{Id: "t3", Type: typeURL, Data: protoutil.NewAny(&testproto.Test{StringField: "s1", ProtoField: &testproto.EmbeddedMessage{AnotherStringField: "ss2"}})},
			{Id: "t4", Type: typeURL, Data: protoutil.NewAny(&testproto.Test{StringField: "s2", ProtoField: &testproto.EmbeddedMessage{AnotherStringField: "ss1"}})},
		}

		_, err := backend.Put(t.Context(), all)
		require.NoError(t, err)

		syncLatest := func(recordType string, filter storage.FilterExpression) [][2]string {
			_, _, seq, err := backend.SyncLatest(t.Context(), recordType, filter)
			require.NoError(t, err)
			records, err := iterutil.CollectWithError(seq)
			require.NoError(t, err)
			refs := make([][2]string, len(records))
			for i, record := range records {
				refs[i] = [2]string{record.Type, record.Id}
			}
			return refs
		}

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t1"},
			{typeURL, "t2"},
			{typeURL, "t3"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "s1")))

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t4"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "s2")))

		require.NoError(t, backend.SetOptions(
			t.Context(),
			typeURL,
			&databroker.Options{
				IndexableFields: []string{
					"string_field",
					"proto_field.another_string_field",
				},
			},
		))

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t1"},
			{typeURL, "t2"},
			{typeURL, "t3"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "s1")))

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t4"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("string_field", "s2")))

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t1"},
			{typeURL, "t4"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("proto_field.another_string_field", "ss1")))

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t2"},
			{typeURL, "t3"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("proto_field.another_string_field", "ss2")))

		require.NoError(t, backend.SetOptions(
			t.Context(),
			typeURL,
			&databroker.Options{
				IndexableFields: []string{
					"proto_field.another_string_field",
				},
			},
		))

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t1"},
			{typeURL, "t4"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("proto_field.another_string_field", "ss1")))

		assert.ElementsMatch(t, [][2]string{
			{typeURL, "t2"},
			{typeURL, "t3"},
		}, syncLatest(typeURL, storage.MustEqualsFilterExpression("proto_field.another_string_field", "ss2")))
	})

	t.Run("deleted record is not found by its old value", func(t *testing.T) {
		put := func(t *testing.T, record *databroker.Record) {
			t.Helper()
			_, err := backend.Put(t.Context(), []*databroker.Record{record})
			require.NoError(t, err)
		}
		testRecord := func(recordType, id, value string) *databroker.Record {
			return &databroker.Record{Type: recordType, Id: id, Data: protoutil.NewAny(&testproto.Test{StringField: value})}
		}
		ids := func(t *testing.T, recordType, value string) []string {
			t.Helper()
			_, _, seq, err := backend.SyncLatest(t.Context(), recordType, storage.MustEqualsFilterExpression("string_field", value))
			require.NoError(t, err)
			records, err := iterutil.CollectWithError(seq)
			require.NoError(t, err)
			found := make([]string, len(records))
			for i, record := range records {
				found[i] = record.GetId()
			}
			return found
		}

		for _, tc := range []struct {
			name, recordType string
			capacity         *uint64
			remove           func(t *testing.T, recordType string)
		}{
			{"delete with empty data", "index-delete-empty-data", nil, func(t *testing.T, recordType string) {
				record := testRecord(recordType, "r1", "")
				record.DeletedAt = timestamppb.Now()
				put(t, record)
			}},
			{"delete with nil data", "index-delete-nil-data", nil, func(t *testing.T, recordType string) {
				put(t, &databroker.Record{Type: recordType, Id: "r1", DeletedAt: timestamppb.Now()})
			}},
			{"ttl expiry", "index-ttl-expiry", nil, func(t *testing.T, recordType string) {
				time.Sleep(10 * time.Millisecond)
				require.NoError(t, backend.Clean(t.Context(), storage.CleanOptions{
					RemoveRecordChangesBefore: time.Now().Add(-time.Hour),
					RecordTTLs:                map[string]time.Duration{recordType: time.Millisecond},
				}))
			}},
			{"capacity eviction", "index-capacity-eviction", proto.Uint64(1), func(t *testing.T, recordType string) {
				put(t, testRecord(recordType, "r2", "other"))
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				recordType := tc.recordType
				require.NoError(t, backend.SetOptions(t.Context(), recordType, &databroker.Options{
					IndexableFields: []string{"string_field"},
					Capacity:        tc.capacity,
				}))
				put(t, testRecord(recordType, "r1", "old"))
				tc.remove(t, recordType)
				put(t, testRecord(recordType, "r1", "new"))

				assert.Empty(t, ids(t, recordType, "old"))
				assert.Equal(t, []string{"r1"}, ids(t, recordType, "new"))
			})
		}
	})
}

func TestFilter(t *testing.T, backend storage.Backend) {
	t.Helper()

	withCIDR, err := structpb.NewStruct(map[string]any{
		"$index": map[string]any{
			"cidr": "192.168.0.0/16",
		},
	})
	require.NoError(t, err)

	all := []*databroker.Record{
		{Type: "filter-test-1", Id: "id-1", Data: protoutil.NewAny(withCIDR)},
		{Type: "filter-test-1", Id: "id-2", Data: protoutil.NewAnyString("id-2")},
		{Type: "filter-test-1", Id: "id-3", Data: protoutil.NewAnyString("id-3")},
		{Type: "filter-test-1", Id: "id-4", Data: protoutil.NewAny(withCIDR)},
		{Type: "filter-test-2", Id: "id-1", Data: protoutil.NewAny(withCIDR)},
		{Type: "filter-test-2", Id: "id-2", Data: protoutil.NewAnyString("id-2")},
		{Type: "filter-test-2", Id: "id-3", Data: protoutil.NewAnyString("id-3")},
		{Type: "filter-test-3", Id: "id-1", Data: protoutil.NewAny(withCIDR)},
		{Type: "filter-test-3", Id: "id-2", Data: protoutil.NewAnyString("id-2")},
		{Type: "filter-test-3", Id: "id-3", Data: protoutil.NewAnyString("id-3")},
	}

	_, err = backend.Put(t.Context(), all)
	require.NoError(t, err)

	syncLatest := func(recordType string, filter storage.FilterExpression) [][2]string {
		_, _, seq, err := backend.SyncLatest(t.Context(), recordType, filter)
		require.NoError(t, err)
		records, err := iterutil.CollectWithError(seq)
		require.NoError(t, err)
		refs := make([][2]string, len(records))
		for i, record := range records {
			refs[i] = [2]string{record.Type, record.Id}
		}
		return refs
	}

	assert.Equal(t,
		[][2]string{
			{"filter-test-1", "id-1"},
			{"filter-test-1", "id-2"},
			{"filter-test-1", "id-3"},
			{"filter-test-1", "id-4"},
			{"filter-test-2", "id-1"},
			{"filter-test-2", "id-2"},
			{"filter-test-2", "id-3"},
			{"filter-test-3", "id-1"},
			{"filter-test-3", "id-2"},
			{"filter-test-3", "id-3"},
		},
		syncLatest("", nil),
		"should return all records when there is no filter")
	assert.Equal(t,
		[][2]string{
			{"filter-test-2", "id-1"},
			{"filter-test-2", "id-2"},
			{"filter-test-2", "id-3"},
		},
		syncLatest("filter-test-2", nil),
		"should filter by record type")
	assert.Equal(t,
		[][2]string{
			{"filter-test-1", "id-1"},
			{"filter-test-2", "id-1"},
			{"filter-test-3", "id-1"},
		},
		syncLatest("", storage.MustEqualsFilterExpression("id", "id-1")),
		"should filter by id")
	assert.Equal(t,
		[][2]string{
			{"filter-test-2", "id-1"},
		},
		syncLatest("filter-test-2", storage.MustEqualsFilterExpression("id", "id-1")),
		"should filter by record type and id")
	assert.Equal(t,
		[][2]string{
			{"filter-test-1", "id-1"},
			{"filter-test-1", "id-4"},
			{"filter-test-2", "id-1"},
			{"filter-test-3", "id-1"},
		},
		syncLatest("", storage.MustEqualsFilterExpression("$index", "192.168.0.1")),
		"should filter by index")
	assert.Equal(t,
		[][2]string{
			{"filter-test-2", "id-1"},
		},
		syncLatest("filter-test-2", storage.MustEqualsFilterExpression("$index", "192.168.0.1")),
		"should filter by record type and index")
	assert.Equal(
		t,
		[][2]string{
			{"filter-test-1", "id-1"},
			{"filter-test-1", "id-4"},
		},
		syncLatest("filter-test-1", storage.AndFilterExpression{
			storage.OrFilterExpression{
				storage.MustEqualsFilterExpression("id", "id-1"),
				storage.MustEqualsFilterExpression("id", "id-2"),
				storage.MustEqualsFilterExpression("id", "id-4"),
			},
			storage.MustEqualsFilterExpression("$index", "192.168.0.1"),
		}),
	)
}

func TestSyncOldRecords(t *testing.T, backend storage.Backend) {
	t.Helper()

	sync := func(serverVersion, afterRecordVersion uint64) ([]string, error) {
		stream := backend.Sync(t.Context(), "", serverVersion, afterRecordVersion, false)

		var ids []string
		for record, err := range stream {
			if err != nil {
				return nil, err
			}
			if record.Type == storage.ControlFrameRecordType {
				continue
			}
			ids = append(ids, record.GetId())
		}
		return ids, nil
	}
	syncLatest := func() (serverVersion, latestRecordVersion uint64, ids []string, err error) {
		serverVersion, latestRecordVersion, stream, err := backend.SyncLatest(t.Context(), "", nil)
		if err != nil {
			return 0, 0, nil, err
		}

		for record, err := range stream {
			if err != nil {
				return 0, 0, nil, err
			}
			ids = append(ids, record.GetId())
		}
		return serverVersion, latestRecordVersion, ids, nil
	}

	serverVersion, recordVersion, ids, err := syncLatest()
	assert.NotZero(t, serverVersion)
	assert.Empty(t, ids)
	assert.NoError(t, err)

	ids, err = sync(serverVersion, recordVersion)
	assert.Empty(t, ids)
	assert.NoError(t, err)

	rs1 := []*databroker.Record{{Type: "example", Id: "r1", Data: protoutil.NewAnyString("r1")}}
	rs2 := []*databroker.Record{{Type: "example", Id: "r2", Data: protoutil.NewAnyString("r2")}}
	rs3 := []*databroker.Record{{Type: "example", Id: "r3", Data: protoutil.NewAnyString("r3")}}

	_, err = backend.Put(t.Context(), rs1)
	require.NoError(t, err)
	time.Sleep(time.Millisecond)
	_, err = backend.Put(t.Context(), rs2)
	require.NoError(t, err)
	time.Sleep(time.Millisecond)
	tm3 := time.Now()
	_, err = backend.Put(t.Context(), rs3)
	require.NoError(t, err)
	time.Sleep(time.Millisecond)

	_, recordVersion, ids, err = syncLatest()
	assert.Equal(t, rs3[0].Version, recordVersion)
	assert.Len(t, ids, 3)
	assert.NoError(t, err)

	ids, err = sync(serverVersion, rs1[0].Version)
	assert.Len(t, ids, 2)
	assert.NoError(t, err)

	err = backend.Clean(t.Context(), storage.CleanOptions{RemoveRecordChangesBefore: tm3})
	require.NoError(t, err)

	ids, err = sync(serverVersion, rs1[0].Version)
	assert.Len(t, ids, 0)
	assert.ErrorIs(t, err, storage.ErrInvalidRecordVersion)
}

type mockRegistryWatchServer struct {
	registry.Registry_WatchServer
	context context.Context
	send    func(*registry.ServiceList) error
}

func (m mockRegistryWatchServer) Context() context.Context {
	return m.context
}

func (m mockRegistryWatchServer) Send(res *registry.ServiceList) error {
	return m.send(res)
}

func TestRegistry(t *testing.T, backend registry.RegistryServer) {
	t.Helper()

	listResults := make(chan *registry.ServiceList, 1)
	eg, ctx := errgroup.WithContext(t.Context())
	eg.Go(func() error {
		srv := mockRegistryWatchServer{
			context: ctx,
			send: func(res *registry.ServiceList) error {
				select {
				case <-ctx.Done():
					return context.Cause(ctx)
				case listResults <- res:
				}
				return nil
			},
		}
		err := backend.Watch(&registry.ListRequest{
			Kinds: []registry.ServiceKind{
				registry.ServiceKind_AUTHENTICATE,
				registry.ServiceKind_CONSOLE,
			},
		}, srv)
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	})
	eg.Go(func() error {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case res := <-listResults:
			testutil.AssertProtoEqual(t, &registry.ServiceList{}, res)
		}

		res, err := backend.Report(ctx, &registry.RegisterRequest{
			Services: []*registry.Service{
				{Kind: registry.ServiceKind_AUTHENTICATE, Endpoint: "authenticate.example.com"},
				{Kind: registry.ServiceKind_AUTHORIZE, Endpoint: "authorize.example.com"},
				{Kind: registry.ServiceKind_CONSOLE, Endpoint: "console.example.com"},
			},
		})
		if err != nil {
			return fmt.Errorf("error reporting status: %w", err)
		}
		assert.NotEqual(t, 0, res.GetCallBackAfter())

		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case res := <-listResults:
			testutil.AssertProtoEqual(t, &registry.ServiceList{
				Services: []*registry.Service{
					{Kind: registry.ServiceKind_AUTHENTICATE, Endpoint: "authenticate.example.com"},
					{Kind: registry.ServiceKind_CONSOLE, Endpoint: "console.example.com"},
				},
			}, res)
		}

		return context.Canceled
	})
	err := eg.Wait()
	if errors.Is(err, context.Canceled) {
		err = nil
	}
	assert.NoError(t, err)
}

func TestClear(t *testing.T, backend storage.Backend) {
	ctx := t.Context()

	ok, err := backend.Lease(ctx, "example", "example-1", time.Minute, &structpb.Struct{Fields: map[string]*structpb.Value{
		"key": structpb.NewStringValue("value"),
	}})
	require.NoError(t, err)
	assert.True(t, ok, "lease should be taken successfully")

	err = backend.SetCheckpoint(ctx, 11, 22)
	assert.NoError(t, err)

	err = backend.SetOptions(ctx, grpcutil.GetTypeURL(new(session.Session)), &databroker.Options{
		Capacity: proto.Uint64(3),
	})
	require.NoError(t, err)

	_, err = backend.Put(ctx, []*databroker.Record{
		databroker.NewRecord(&session.Session{Id: "s1"}),
		databroker.NewRecord(&session.Session{Id: "s2"}),
		databroker.NewRecord(&session.Session{Id: "s3"}),
		databroker.NewRecord(&session.Session{Id: "s4"}),
		databroker.NewRecord(&session.Session{Id: "s5"}),
	})
	require.NoError(t, err)

	oldServerVersion, _, _, err := backend.Versions(ctx)
	require.NoError(t, err)

	// use a shorter timeout for the sequence so we don't hang on error
	seqCtx, clearTimeout := context.WithTimeout(ctx, 3*time.Second)
	defer clearTimeout()
	syncSeq := backend.Sync(seqCtx, "", oldServerVersion, 1, true)

	err = backend.Clear(ctx)
	assert.NoError(t, err)

	_, err = iterutil.CollectWithError(syncSeq)
	assert.Error(t, err,
		"should abort sync iterators")

	newServerVersion, _, _, err := backend.Versions(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, oldServerVersion, newServerVersion,
		"server version should change after clear")

	checkpointServerVersion, checkpointRecordVersion, err := backend.GetCheckpoint(ctx)
	assert.NoError(t, err)
	assert.Zero(t, checkpointServerVersion, "should clear checkpoint server version")
	assert.Zero(t, checkpointRecordVersion, "should clear checkpoint record version")

	// options, err := backend.GetOptions(ctx, grpcutil.GetTypeURL(new(session.Session)))
	// assert.Error(t, err)
	// assert.Nil(t, options)
	// st, ok := status.FromError(err)
	// assert.True(t, ok)
	// assert.Equal(t, st.Code(), codes.NotFound)

	_, _, syncLatestSeq, err := backend.SyncLatest(seqCtx, "", nil)
	require.NoError(t, err)
	records, err := iterutil.CollectWithError(syncLatestSeq)
	assert.NoError(t, err)
	assert.Empty(t, records)

	ok, err = backend.Lease(ctx, "example", "example-2", time.Minute, &structpb.Struct{Fields: map[string]*structpb.Value{
		"key": structpb.NewStringValue("value"),
	}})
	require.NoError(t, err)
	assert.False(t, ok, "lease should already be held")
}

// truncateTimestamps truncates Timestamp messages to 1 µs precision.
func truncateTimestamps(ts ...*timestamppb.Timestamp) {
	for _, t := range ts {
		t.Nanos = (t.Nanos / 1000) * 1000
	}
}

// testPutIfMatchVersion verifies the optimistic-locking behavior of
// Put(..., storage.WithIfMatchVersion()).
func testPutIfMatchVersion(ctx context.Context, t *testing.T, backend storage.Backend) {
	t.Helper()

	const recordType = "if-match-version-test"
	newRecord := func(id, value string, version uint64) *databroker.Record {
		return &databroker.Record{
			Type:    recordType,
			Id:      id,
			Version: version,
			Data: protoutil.NewAny(protoutil.NewStructMap(map[string]*structpb.Value{
				"value": protoutil.NewStructString(value),
			})),
		}
	}
	// putUnconditionally stores a record and returns its stored version.
	putUnconditionally := func(t *testing.T, id, value string) uint64 {
		records := []*databroker.Record{newRecord(id, value, 0)}
		_, err := backend.Put(ctx, records)
		require.NoError(t, err)
		return records[0].GetVersion()
	}
	getValue := func(t *testing.T, id string) string {
		record, err := backend.Get(ctx, recordType, id)
		require.NoError(t, err)
		var v structpb.Value
		require.NoError(t, record.GetData().UnmarshalTo(&v))
		return v.GetStructValue().GetFields()["value"].GetStringValue()
	}

	t.Run("creates a record that does not exist yet", func(t *testing.T) {
		records := []*databroker.Record{newRecord("create", "v1", 0)}
		_, err := backend.Put(ctx, records, storage.WithIfMatchVersion())
		require.NoError(t, err)
		assert.NotZero(t, records[0].GetVersion(), "the stored version is returned")
		assert.Equal(t, "v1", getValue(t, "create"))
	})

	t.Run("refuses to create a record that already exists", func(t *testing.T) {
		putUnconditionally(t, "exists", "v1")

		_, err := backend.Put(ctx, []*databroker.Record{newRecord("exists", "v2", 0)}, storage.WithIfMatchVersion())
		assert.ErrorIs(t, err, databroker.ErrRecordVersionMismatch)
		assert.Equal(t, "v1", getValue(t, "exists"))
	})

	t.Run("updates a record at the version last read", func(t *testing.T) {
		current := putUnconditionally(t, "update", "v1")

		records := []*databroker.Record{newRecord("update", "v2", current)}
		_, err := backend.Put(ctx, records, storage.WithIfMatchVersion())
		require.NoError(t, err)
		assert.Greater(t, records[0].GetVersion(), current)
		assert.Equal(t, "v2", getValue(t, "update"))
	})

	t.Run("refuses a stale version and writes nothing", func(t *testing.T) {
		stale := putUnconditionally(t, "stale", "v1")
		putUnconditionally(t, "stale", "v2")

		_, err := backend.Put(ctx, []*databroker.Record{newRecord("stale", "v3", stale)}, storage.WithIfMatchVersion())
		assert.ErrorIs(t, err, databroker.ErrRecordVersionMismatch)
		assert.Equal(t, "v2", getValue(t, "stale"))
	})

	t.Run("rejects the whole batch when one record is stale", func(t *testing.T) {
		currentA := putUnconditionally(t, "batch-a", "a1")
		staleB := putUnconditionally(t, "batch-b", "b1")
		putUnconditionally(t, "batch-b", "b2")

		_, err := backend.Put(ctx, []*databroker.Record{
			newRecord("batch-a", "a2", currentA),
			newRecord("batch-b", "b3", staleB),
		}, storage.WithIfMatchVersion())
		assert.ErrorIs(t, err, databroker.ErrRecordVersionMismatch)
		assert.Equal(t, "a1", getValue(t, "batch-a"), "the fresh record is not written either")
		assert.Equal(t, "b2", getValue(t, "batch-b"))
	})

	t.Run("deletes a record at the version last read", func(t *testing.T) {
		stale := putUnconditionally(t, "delete", "v1")
		current := putUnconditionally(t, "delete", "v2")

		deletion := func(version uint64) *databroker.Record {
			return &databroker.Record{Type: recordType, Id: "delete", Version: version, DeletedAt: timestamppb.Now()}
		}
		_, err := backend.Put(ctx, []*databroker.Record{deletion(stale)}, storage.WithIfMatchVersion())
		assert.ErrorIs(t, err, databroker.ErrRecordVersionMismatch)
		assert.Equal(t, "v2", getValue(t, "delete"), "a stale delete leaves the record in place")

		_, err = backend.Put(ctx, []*databroker.Record{deletion(current)}, storage.WithIfMatchVersion())
		require.NoError(t, err)
		_, err = backend.Get(ctx, recordType, "delete")
		assert.Equal(t, codes.NotFound, status.Code(err))
	})

	t.Run("refuses to update a record deleted since it was read", func(t *testing.T) {
		read := putUnconditionally(t, "deleted-since-read", "v1")
		_, err := backend.Put(ctx, []*databroker.Record{
			{Type: recordType, Id: "deleted-since-read", DeletedAt: timestamppb.Now()},
		})
		require.NoError(t, err)

		_, err = backend.Put(ctx, []*databroker.Record{newRecord("deleted-since-read", "v2", read)}, storage.WithIfMatchVersion())
		assert.ErrorIs(t, err, databroker.ErrRecordVersionMismatch)
		_, err = backend.Get(ctx, recordType, "deleted-since-read")
		assert.Equal(t, codes.NotFound, status.Code(err), "a write at a stale version must not bring the record back")
	})

	t.Run("rejects a batch that names the same record twice", func(t *testing.T) {
		current := putUnconditionally(t, "duplicate", "v1")

		_, err := backend.Put(ctx, []*databroker.Record{
			newRecord("duplicate", "v2", current),
			newRecord("duplicate", "v3", current),
		}, storage.WithIfMatchVersion())
		assert.ErrorIs(t, err, databroker.ErrDuplicateRecord)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		assert.Equal(t, "v1", getValue(t, "duplicate"), "nothing is written")
	})

	t.Run("ignores the version without the option", func(t *testing.T) {
		putUnconditionally(t, "unconditional", "v1")

		_, err := backend.Put(ctx, []*databroker.Record{newRecord("unconditional", "v2", 12345)})
		require.NoError(t, err)
		assert.Equal(t, "v2", getValue(t, "unconditional"))
	})

	t.Run("exactly one concurrent writer wins", func(t *testing.T) {
		current := putUnconditionally(t, "race", "v1")

		const writers = 8
		var wins, losses atomic.Int32
		var wg sync.WaitGroup
		for i := range writers {
			wg.Go(func() {
				_, err := backend.Put(ctx, []*databroker.Record{
					newRecord("race", fmt.Sprintf("writer-%d", i), current),
				}, storage.WithIfMatchVersion())
				switch {
				case err == nil:
					wins.Add(1)
				case databroker.IsRecordVersionMismatch(err):
					losses.Add(1)
				default:
					assert.NoError(t, err)
				}
			})
		}
		wg.Wait()
		assert.Equal(t, int32(1), wins.Load())
		assert.Equal(t, int32(writers-1), losses.Load())
	})
}
