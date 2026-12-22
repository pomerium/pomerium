package bucket

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"gocloud.dev/gcerrors"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

const (
	changesPrefix   = "changes/"
	snapshotKey     = "snapshots/latest.zst"
	snapshotLease   = "databroker/bucket/snapshot"
	snapshotLeaseTT = 60 * time.Second

	DefaultFullSyncInterval = 5 * time.Minute
	DefaultSnapshotInterval = 5 * time.Minute
	snapshotMinChanges      = 1000
	markerLagWindow         = 30 * time.Second

	changeOpRecord  byte = 1
	changeOpClear   byte = 2
	snapshotMagic   byte = 2
	maxMarkerKeyLen      = 900
)

type changeMarker struct {
	op  byte
	key string
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (b *Backend) nextHLC() int64 {
	now := time.Now().UnixNano()
	for {
		cur := b.hlcNano.Load()
		next := now
		if next <= cur {
			next = cur + 1
		}
		if b.hlcNano.CompareAndSwap(cur, next) {
			return next
		}
	}
}

func (b *Backend) observeHLC(markerKey string) {
	ts, ok := parseMarkerNano(markerKey)
	if !ok {
		return
	}
	for {
		cur := b.hlcNano.Load()
		if ts <= cur {
			return
		}
		if b.hlcNano.CompareAndSwap(cur, ts) {
			return
		}
	}
}

func parseMarkerNano(key string) (int64, bool) {
	rest := strings.TrimPrefix(key, changesPrefix)
	if len(rest) < 20 {
		return 0, false
	}
	ts, err := strconv.ParseInt(rest[:20], 10, 64)
	return ts, err == nil
}

func (b *Backend) isOwnMarker(key string) bool {
	rest := strings.TrimPrefix(key, changesPrefix)
	return len(rest) > 21+len(b.replicaID) &&
		rest[20] == '-' &&
		rest[21:21+len(b.replicaID)] == b.replicaID &&
		rest[21+len(b.replicaID)] == '-'
}

// makeChangeMarker encodes the op and escaped record key directly in the marker
// object name so pollChanges needs zero marker body reads. Keys that would
// exceed maxMarkerKeyLen fall back to an encrypted marker body ("-b").
func (b *Backend) makeChangeMarker(op byte, key string) (string, []byte) {
	base := fmt.Sprintf("%s%020d-%s-%s", changesPrefix, b.nextHLC(), b.replicaID, randomHex(4))
	if op == changeOpClear {
		return base + "-c", nil
	}
	inline := base + "-r-" + url.PathEscape(key)
	if len(inline) <= maxMarkerKeyLen {
		return inline, nil
	}
	return base + "-b", encodeChangeMarker(op, key)
}

func parseChangeMarkerKey(mk string) (changeMarker, bool) {
	rest, ok := strings.CutPrefix(mk, changesPrefix)
	if !ok {
		return changeMarker{}, false
	}
	parts := strings.SplitN(rest, "-", 5)
	if len(parts) < 4 {
		return changeMarker{}, false
	}
	switch parts[3] {
	case "c":
		return changeMarker{op: changeOpClear}, true
	case "r":
		if len(parts) != 5 {
			return changeMarker{}, false
		}
		key, err := url.PathUnescape(parts[4])
		if err != nil || key == "" {
			return changeMarker{}, false
		}
		return changeMarker{op: changeOpRecord, key: key}, true
	default:
		return changeMarker{}, false
	}
}

func encodeChangeMarker(op byte, key string) []byte {
	buf := make([]byte, 0, 1+len(key))
	buf = append(buf, op)
	buf = append(buf, key...)
	return buf
}

func decodeChangeMarker(raw []byte) (changeMarker, error) {
	if len(raw) < 1 {
		return changeMarker{}, errors.New("bucket: empty change marker")
	}
	return changeMarker{op: raw[0], key: string(raw[1:])}, nil
}

func (b *Backend) writeChangeMarker(ctx context.Context, op byte, key string) error {
	mk, payload := b.makeChangeMarker(op, key)
	var err error
	for attempt := range 3 {
		if _, err = b.objects.write(ctx, mk, payload, nil); err == nil {
			b.dirtySinceSnap.Add(1)
			return nil
		}
		if ctx.Err() != nil || attempt == 2 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond << attempt):
		}
	}
	return err
}

func lagCursor(lastKey string, lag time.Duration) string {
	if lastKey == "" {
		return ""
	}
	ts, ok := parseMarkerNano(lastKey)
	if !ok {
		return ""
	}
	windowStart := max(int64(0), time.Now().UnixNano()-lag.Nanoseconds())
	if windowStart > ts {
		return lastKey
	}
	return fmt.Sprintf("%s%020d", changesPrefix, windowStart)
}

// pollChanges lists change markers starting markerLagWindow before now (or
// strictly after lastChangeKey once no writes occurred inside markerLagWindow)
// so out-of-order uploads and clock-skewed writers below the cursor are caught
// immediately. Markers are hints only: op and key are parsed from the object
// name (zero marker body reads) and each unique target key is refreshed from
// the authoritative records/ object so a delayed older marker can never
// overwrite a newer write or revive a tombstone.
func (b *Backend) pollChanges(ctx context.Context) error {
	b.mu.Lock()
	cursor := b.lastChangeKey
	b.mu.Unlock()

	objs, err := b.objects.listAfter(ctx, changesPrefix, lagCursor(cursor, markerLagWindow))
	if err != nil {
		return err
	}
	if len(objs) == 0 {
		return nil
	}

	var pending []listed
	b.mu.Lock()
	for _, o := range objs {
		if _, seen := b.seenMarkers[o.key]; seen {
			continue
		}
		pending = append(pending, o)
	}
	b.mu.Unlock()

	if len(pending) == 0 {
		return nil
	}

	results := make([]changeMarker, len(pending))
	var needRead []int
	for i, o := range pending {
		b.observeHLC(o.key)
		if b.isOwnMarker(o.key) {
			continue
		}
		if m, ok := parseChangeMarkerKey(o.key); ok {
			results[i] = m
			continue
		}
		needRead = append(needRead, i)
	}
	if len(needRead) > 0 {
		eg, gctx := errgroup.WithContext(ctx)
		eg.SetLimit(16)
		for _, idx := range needRead {
			o := pending[idx]
			eg.Go(func() error {
				raw, _, rerr := b.objects.read(gctx, o.key)
				if gcerrors.Code(rerr) == gcerrors.NotFound {
					return nil
				}
				if rerr != nil {
					log.Ctx(gctx).Error().Err(rerr).Str("key", o.key).Msg("databroker/bucket: read change marker")
					return gctx.Err()
				}
				m, derr := decodeChangeMarker(raw)
				if derr != nil {
					log.Ctx(gctx).Error().Err(derr).Str("key", o.key).Msg("databroker/bucket: decode change marker")
					return nil
				}
				results[idx] = m
				return nil
			})
		}
		if err := eg.Wait(); err != nil {
			return err
		}
	}

	dirty := make(map[string]struct{})
	for _, m := range results {
		switch m.op {
		case changeOpClear:
			b.mu.Lock()
			clear(b.entries)
			clear(b.misses)
			b.mu.Unlock()
			if err := b.localStore.Clear(ctx); err != nil {
				return err
			}
			clear(dirty)
		case changeOpRecord:
			if m.key != "" {
				dirty[m.key] = struct{}{}
			}
		}
	}

	if len(dirty) > 0 {
		reg, rctx := errgroup.WithContext(ctx)
		reg.SetLimit(16)
		for key := range dirty {
			reg.Go(func() error {
				mu := b.stripe(key)
				mu.Lock()
				defer mu.Unlock()
				if err := b.refreshLocked(rctx, key); err != nil && gcerrors.Code(err) != gcerrors.NotFound {
					log.Ctx(rctx).Error().Err(err).Str("key", key).Msg("databroker/bucket: refresh")
				}
				return rctx.Err()
			})
		}
		if err := reg.Wait(); err != nil {
			return err
		}
	}

	lastKey := objs[len(objs)-1].key
	lastTS, _ := parseMarkerNano(lastKey)
	pruneBefore := lastTS - (2 * markerLagWindow).Nanoseconds()
	b.mu.Lock()
	if lastKey > b.lastChangeKey {
		b.lastChangeKey = lastKey
	}
	for _, o := range pending {
		ts, _ := parseMarkerNano(o.key)
		b.seenMarkers[o.key] = ts
	}
	for k, ts := range b.seenMarkers {
		if ts < pruneBefore {
			delete(b.seenMarkers, k)
		}
	}
	b.mu.Unlock()
	return nil
}

// WriteSnapshot acquires the snapshot lease and writes a single zstd-compressed,
// encrypted snapshot of all live local records so cold replicas boot in 1 read.
func (b *Backend) WriteSnapshot(ctx context.Context) error {
	acquired, err := b.Lease(ctx, snapshotLease, b.replicaID, snapshotLeaseTT, nil)
	if err != nil || !acquired {
		return err
	}

	// Catch up all change markers first so lastChangeKey reflects both peer
	// writes and this replica's own writes prior to snapshotting.
	if err := b.pollChanges(ctx); err != nil {
		return err
	}

	// Capture a safe change cursor and recent seen markers BEFORE reading local
	// state so any delayed marker not in seenMarkers is caught on cold start while
	// already-snapshotted markers inside markerLagWindow are not re-read.
	b.mu.Lock()
	cursor := b.lastChangeKey
	entriesCopy := make(map[string]entry, len(b.entries))
	for k, v := range b.entries {
		entriesCopy[k] = v
	}
	cursorTS, _ := parseMarkerNano(cursor)
	cutoff := cursorTS - (2 * markerLagWindow).Nanoseconds()
	recentMarkers := make([]string, 0, len(b.seenMarkers))
	for k, ts := range b.seenMarkers {
		if ts >= cutoff {
			recentMarkers = append(recentMarkers, k)
		}
	}
	b.mu.Unlock()

	_, _, seq, err := b.localStore.SyncLatest(ctx, "", nil)
	if err != nil {
		return err
	}

	var raw bytes.Buffer
	zw, err := zstd.NewWriter(&raw, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return err
	}
	var hdr []byte
	hdr = append(hdr, snapshotMagic)
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(len(cursor)))
	hdr = append(hdr, cursor...)
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(len(recentMarkers)))
	for _, mk := range recentMarkers {
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(mk)))
		hdr = append(hdr, mk...)
	}
	if _, err := zw.Write(hdr); err != nil {
		_ = zw.Close()
		return err
	}

	var recHdr [2 + len(checksum{}) + 8 + 4]byte
	for rec, rerr := range seq {
		if rerr != nil {
			_ = zw.Close()
			return rerr
		}
		if rec.GetDeletedAt() != nil {
			continue
		}
		key := recordKey(rec.GetType(), rec.GetId())
		e := entriesCopy[key]
		stored := proto.CloneOf(rec)
		stored.Version = 0
		rb, merr := proto.Marshal(stored)
		if merr != nil {
			_ = zw.Close()
			return merr
		}
		binary.BigEndian.PutUint16(recHdr[0:2], uint16(len(key)))
		copy(recHdr[2:18], e.sum[:])
		binary.BigEndian.PutUint64(recHdr[18:26], uint64(e.modTime.UnixNano()))
		binary.BigEndian.PutUint32(recHdr[26:30], uint32(len(rb)))
		if _, werr := zw.Write(recHdr[:]); werr != nil {
			_ = zw.Close()
			return werr
		}
		if _, werr := zw.Write([]byte(key)); werr != nil {
			_ = zw.Close()
			return werr
		}
		if _, werr := zw.Write(rb); werr != nil {
			_ = zw.Close()
			return werr
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if _, err := b.objects.write(ctx, snapshotKey, raw.Bytes(), nil); err != nil {
		return err
	}
	b.dirtySinceSnap.Store(0)
	b.mu.Lock()
	b.lastSnapshot = time.Now()
	b.mu.Unlock()
	return nil
}

// loadSnapshot loads snapshots/latest.zst into the local copy and sets
// lastChangeKey. Returns false if no valid snapshot exists yet.
func (b *Backend) loadSnapshot(ctx context.Context) (bool, error) {
	compressed, _, err := b.objects.read(ctx, snapshotKey)
	if gcerrors.Code(err) == gcerrors.NotFound {
		return false, nil
	}
	if err != nil {
		log.Ctx(ctx).Warn().Err(err).Msg("databroker/bucket: snapshot unreadable, falling back to full list")
		return false, nil
	}
	zr, err := zstd.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return false, nil
	}
	defer zr.Close()

	var magic [1]byte
	if _, err := io.ReadFull(zr, magic[:]); err != nil || magic[0] != snapshotMagic {
		return false, nil
	}
	var clenBuf [4]byte
	if _, err := io.ReadFull(zr, clenBuf[:]); err != nil {
		return false, nil
	}
	clen := binary.BigEndian.Uint32(clenBuf[:])
	cursorBytes := make([]byte, clen)
	if _, err := io.ReadFull(zr, cursorBytes); err != nil {
		return false, nil
	}
	cursor := string(cursorBytes)

	var mcountBuf [4]byte
	if _, err := io.ReadFull(zr, mcountBuf[:]); err != nil {
		return false, nil
	}
	mcount := int(binary.BigEndian.Uint32(mcountBuf[:]))
	seen := make(map[string]int64, mcount)
	var mlenBuf [2]byte
	for range mcount {
		if _, err := io.ReadFull(zr, mlenBuf[:]); err != nil {
			return false, nil
		}
		mbuf := make([]byte, binary.BigEndian.Uint16(mlenBuf[:]))
		if _, err := io.ReadFull(zr, mbuf); err != nil {
			return false, nil
		}
		mk := string(mbuf)
		ts, _ := parseMarkerNano(mk)
		seen[mk] = ts
	}

	const batchSize = 2000
	batch := make([]*databroker.Record, 0, batchSize)
	newEntries := make(map[string]entry)
	var recHdr [2 + len(checksum{}) + 8 + 4]byte
	for {
		_, err := io.ReadFull(zr, recHdr[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, nil
		}
		klen := int(binary.BigEndian.Uint16(recHdr[0:2]))
		var sum checksum
		copy(sum[:], recHdr[2:18])
		modNano := int64(binary.BigEndian.Uint64(recHdr[18:26]))
		rlen := int(binary.BigEndian.Uint32(recHdr[26:30]))

		kbuf := make([]byte, klen)
		if _, err := io.ReadFull(zr, kbuf); err != nil {
			return false, nil
		}
		rbuf := make([]byte, rlen)
		if _, err := io.ReadFull(zr, rbuf); err != nil {
			return false, nil
		}
		rec := new(databroker.Record)
		if err := proto.Unmarshal(rbuf, rec); err != nil {
			return false, nil
		}
		key := string(kbuf)
		newEntries[key] = entry{
			sum:        sum,
			recordType: rec.GetType(),
			deleted:    rec.GetDeletedAt() != nil,
			modTime:    time.Unix(0, modNano),
		}
		batch = append(batch, rec)
		if len(batch) >= batchSize {
			b.localStore.loadBatch(batch)
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		b.localStore.loadBatch(batch)
	}

	b.observeHLC(cursor)
	b.mu.Lock()
	for k, v := range newEntries {
		b.entries[k] = v
	}
	for k, ts := range seen {
		b.seenMarkers[k] = ts
	}
	b.lastChangeKey = cursor
	b.lastFullSync = time.Now()
	b.mu.Unlock()
	return true, nil
}
