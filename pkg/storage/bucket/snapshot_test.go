package bucket

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"gocloud.dev/blob/memblob"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

// TestPollCatchesDelayedLowerKeyMarker proves that an out-of-order upload or
// clock-skewed writer whose marker lands AFTER a higher-timestamp marker was
// already polled is still caught on the very next incremental poll (no 5 min
// missed sign-out window).
func TestPollCatchesDelayedLowerKeyMarker(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	key := cryptutil.NewKey()
	shared := memblob.OpenBucket(nil)

	writer, err := New(ctx, noop.NewTracerProvider(), shared, key, WithPollInterval(time.Hour))
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })

	peer, err := New(ctx, noop.NewTracerProvider(), shared, key, WithPollInterval(time.Hour))
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })

	// Seed an active session visible on peer.
	sess := &databroker.Record{Type: "session", Id: "s1", Data: protoutil.NewAnyString("active")}
	_, err = writer.Put(ctx, []*databroker.Record{sess})
	require.NoError(t, err)
	require.NoError(t, peer.poll(ctx))
	got, err := peer.Get(ctx, "session", "s1")
	require.NoError(t, err)
	assert.Nil(t, got.GetDeletedAt())

	// Writer X writes a higher-timestamp marker (t = now) that lands first.
	_, err = writer.Put(ctx, []*databroker.Record{{Type: "session", Id: "other", Data: protoutil.NewAnyString("x")}})
	require.NoError(t, err)
	require.NoError(t, peer.poll(ctx))

	peer.mu.Lock()
	cursorAfterHigh := peer.lastChangeKey
	peer.mu.Unlock()
	highTS, ok := parseMarkerNano(cursorAfterHigh)
	require.True(t, ok)

	// Delayed Writer W's sign-out tombstone for s1 finally finishes uploading
	// with a LOWER timestamp (t = highTS - 5s, below peer.lastChangeKey!).
	tombstone := &databroker.Record{
		Type:       "session",
		Id:         "s1",
		Data:       protoutil.NewAnyString("active"),
		ModifiedAt: timestamppb.Now(),
		DeletedAt:  timestamppb.Now(),
	}
	rawRec, err := proto.Marshal(tombstone)
	require.NoError(t, err)
	rkey := recordKey("session", "s1")
	_, err = writer.objects.write(ctx, rkey, rawRec, nil)
	require.NoError(t, err)
	delayedKey := fmt.Sprintf("%s%020d-delayedwriter-abcd1234-r-%s", changesPrefix, highTS-(5*time.Second).Nanoseconds(), url.PathEscape(rkey))
	require.Less(t, delayedKey, cursorAfterHigh, "delayed marker must sort strictly below peer cursor")
	_, err = writer.objects.write(ctx, delayedKey, nil, nil)
	require.NoError(t, err)

	// Next incremental poll (NOT full sync!) MUST catch the delayed lower-key sign-out.
	require.NoError(t, peer.poll(ctx))
	_, err = peer.Get(ctx, "session", "s1")
	assert.ErrorIs(t, err, storage.ErrNotFound, "delayed lower-key sign-out marker must be applied on next poll")
}

// TestDelayedOlderMarkerCannotReviveTombstone proves that when a tombstone
// marker is applied first and a delayed older marker for the same key arrives
// later inside the lag window, the record stays deleted because the poller
// reads the authoritative records/ object rather than trusting marker bytes.
func TestDelayedOlderMarkerCannotReviveTombstone(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	key := cryptutil.NewKey()
	shared := memblob.OpenBucket(nil)

	writer, err := New(ctx, noop.NewTracerProvider(), shared, key, WithPollInterval(time.Hour))
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })

	peer, err := New(ctx, noop.NewTracerProvider(), shared, key, WithPollInterval(time.Hour))
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })

	// Create active session s1 visible on peer.
	sess := &databroker.Record{Type: "session", Id: "s1", Data: protoutil.NewAnyString("active")}
	_, err = writer.Put(ctx, []*databroker.Record{sess})
	require.NoError(t, err)
	require.NoError(t, peer.poll(ctx))
	_, err = peer.Get(ctx, "session", "s1")
	require.NoError(t, err)

	// Sign out s1 (tombstone written to records/ + tombstone marker lands first).
	del := &databroker.Record{
		Type:      "session",
		Id:        "s1",
		Data:      protoutil.NewAnyString("active"),
		DeletedAt: timestamppb.Now(),
	}
	_, err = writer.Put(ctx, []*databroker.Record{del})
	require.NoError(t, err)
	require.NoError(t, peer.poll(ctx))
	_, err = peer.Get(ctx, "session", "s1")
	require.ErrorIs(t, err, storage.ErrNotFound)

	peer.mu.Lock()
	cursorAfterTombstone := peer.lastChangeKey
	peer.mu.Unlock()
	tombTS, ok := parseMarkerNano(cursorAfterTombstone)
	require.True(t, ok)

	// Delayed older renewal marker for s1 finishes uploading below the cursor.
	rkey := recordKey("session", "s1")
	olderKey := fmt.Sprintf("%s%020d-slowrenewal-9999aaaa-r-%s", changesPrefix, tombTS-(5*time.Second).Nanoseconds(), url.PathEscape(rkey))
	require.Less(t, olderKey, cursorAfterTombstone)
	_, err = writer.objects.write(ctx, olderKey, nil, nil)
	require.NoError(t, err)

	// Next poll sees the delayed older marker, refreshes authoritative records/session/s1,
	// and MUST keep s1 deleted.
	require.NoError(t, peer.poll(ctx))
	_, err = peer.Get(ctx, "session", "s1")
	assert.ErrorIs(t, err, storage.ErrNotFound, "delayed older marker must never revive a tombstoned session")
}

func TestChangeMarkerKeyEncodingAndOverflowFallback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	key := cryptutil.NewKey()
	shared := memblob.OpenBucket(nil)

	writer, err := New(ctx, noop.NewTracerProvider(), shared, key, WithPollInterval(time.Hour))
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })

	peer, err := New(ctx, noop.NewTracerProvider(), shared, key, WithPollInterval(time.Hour))
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })

	// Normal key with hyphens and escaped type parses inline with zero body.
	rkey := recordKey("type.googleapis.com/session.Session", "550e8400-e29b-41d4-a716-446655440000")
	mk, payload := writer.makeChangeMarker(changeOpRecord, rkey)
	assert.Nil(t, payload)
	m, ok := parseChangeMarkerKey(mk)
	require.True(t, ok)
	assert.Equal(t, changeOpRecord, m.op)
	assert.Equal(t, rkey, m.key)

	// Clear marker parses inline with zero body.
	cmk, cpayload := writer.makeChangeMarker(changeOpClear, "")
	assert.Nil(t, cpayload)
	cm, ok := parseChangeMarkerKey(cmk)
	require.True(t, ok)
	assert.Equal(t, changeOpClear, cm.op)

	// Oversized key falls back to "-b" marker with body read and still syncs to peer.
	longID := strings.Repeat("x", 950)
	_, err = writer.Put(ctx, []*databroker.Record{{Type: "session", Id: longID, Data: protoutil.NewAnyString("big")}})
	require.NoError(t, err)
	require.NoError(t, peer.poll(ctx))
	got, err := peer.Get(ctx, "session", longID)
	require.NoError(t, err)
	assert.Equal(t, longID, got.GetId())
}

// TestSnapshotCompressionRealisticSessions measures zstd snapshot compression
// on 10,000 realistic session.Session protobufs vs incompressible random bytes.
func TestSnapshotCompressionRealisticSessions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	key := cryptutil.NewKey()
	shared := memblob.OpenBucket(nil)

	b, err := New(ctx, noop.NewTracerProvider(), shared, key, WithPollInterval(time.Hour))
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })

	now := time.Now()
	const n = 10000
	var rawTotal int
	batch := make([]*databroker.Record, 0, n)
	for i := range n {
		id := fmt.Sprintf("sess-%08d-41d4-a716-446655440000", i)
		s := &session.Session{
			Id:         id,
			UserId:     fmt.Sprintf("user-%06d@example.com", i),
			IssuedAt:   timestamppb.New(now),
			ExpiresAt:  timestamppb.New(now.Add(14 * time.Hour)),
			AccessedAt: timestamppb.New(now),
			OauthToken: &session.OAuthToken{
				// Realistic mix: structured JWT header/claims + random cryptographic signature & refresh token.
				AccessToken:  "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS9vYXV0aDIvZGVmYXVsdCIsInN1YiI6InVzZXIt" + fmt.Sprintf("%06d", i) + "." + randomHex(171),
				RefreshToken: "rt_" + randomHex(32),
				TokenType:    "Bearer",
				ExpiresAt:    timestamppb.New(now.Add(time.Hour)),
			},
			IdToken: &session.IDToken{
				Issuer:   "https://idp.example.com/oauth2/default",
				Subject:  fmt.Sprintf("sub-%06d", i),
				Raw:      "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS9vYXV0aDIvZGVmYXVsdCIsImVtYWlsIjoidXNlci0" + fmt.Sprintf("%06d", i) + "QGV4YW1wbGUuY29tIn0." + randomHex(171),
				IssuedAt: timestamppb.New(now),
			},
			Claims: map[string]*structpb.ListValue{
				"email":  {Values: []*structpb.Value{structpb.NewStringValue(fmt.Sprintf("user-%06d@example.com", i))}},
				"groups": {Values: []*structpb.Value{structpb.NewStringValue("engineering"), structpb.NewStringValue("platform"), structpb.NewStringValue("team-" + strconv.Itoa(i%50))}},
			},
		}
		anyData, merr := anypb.New(s)
		require.NoError(t, merr)
		rec := &databroker.Record{Type: "type.googleapis.com/session.Session", Id: id, Data: anyData}
		raw, merr := proto.Marshal(rec)
		require.NoError(t, merr)
		rawTotal += len(raw)
		batch = append(batch, rec)
	}
	b.localStore.loadBatch(batch)
	require.NoError(t, b.WriteSnapshot(ctx))
	attrs, err := shared.Attributes(ctx, snapshotKey)
	require.NoError(t, err)
	t.Logf("10k realistic sessions: raw=%.2f MiB (avg %d B/rec), zstd+AEAD snapshot=%.2f MiB (%.2fx compression)",
		float64(rawTotal)/(1<<20), rawTotal/n, float64(attrs.Size)/(1<<20), float64(rawTotal)/float64(attrs.Size))
	assert.Less(t, attrs.Size, int64(rawTotal))
}
