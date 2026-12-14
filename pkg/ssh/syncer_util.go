package ssh

import (
	"context"
	"time"

	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/pkg/databrokerutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

const defaultClearTimeout = 30 * time.Second

type FailoverTolerantSyncerHandler interface {
	OnInitialSyncDone()
	DeleteAllRecords(ctx context.Context)
	UpdateRecords(ctx context.Context, serverVersion uint64, records []*databroker.Record)
	GetDataBrokerServiceClient() databroker.DataBrokerServiceClient
	ProcessFailover(ctx context.Context, restoredRecordIDs map[string]struct{})
}

type FailoverTolerantSyncer struct {
	parent                     FailoverTolerantSyncerHandler
	id                         string
	waitingForUpdateAfterClear bool
	initialSyncDone            bool
	clearTimeout               time.Duration
	clearTimer                 *time.Timer
}

var _ databrokerutil.SyncerHandler = (*FailoverTolerantSyncer)(nil)

func NewFailoverTolerantSyncer(
	ctx context.Context,
	id string,
	handler FailoverTolerantSyncerHandler,
	options ...databrokerutil.SyncerOption,
) *databrokerutil.Syncer {
	return databrokerutil.NewSyncer(ctx, id, &FailoverTolerantSyncer{
		parent:       handler,
		id:           id,
		clearTimeout: defaultClearTimeout,
	}, options...)
}

// ClearRecords implements [databrokerutil.SyncerHandler].
func (f *FailoverTolerantSyncer) ClearRecords(ctx context.Context) {
	if !f.initialSyncDone {
		log.Ctx(ctx).Debug().Str("id", f.id).Msg("initial sync done")
		f.initialSyncDone = true
		f.parent.OnInitialSyncDone()
		return
	}
	log.Ctx(ctx).Debug().Str("id", f.id).Msg("received ClearRecords")
	f.waitingForUpdateAfterClear = true
	f.clearTimer = time.AfterFunc(f.clearTimeout, func() {
		log.Ctx(ctx).Warn().Str("id", f.id).
			Msg("syncer timed out waiting for update after clear, local state may be lost")
		f.parent.DeleteAllRecords(ctx)
	})
}

// GetDataBrokerServiceClient implements [databrokerutil.SyncerHandler].
func (f *FailoverTolerantSyncer) GetDataBrokerServiceClient() databroker.DataBrokerServiceClient {
	return f.parent.GetDataBrokerServiceClient()
}

// UpdateRecords implements [databrokerutil.SyncerHandler].
func (f *FailoverTolerantSyncer) UpdateRecords(ctx context.Context, serverVersion uint64, records []*databroker.Record) {
	if f.waitingForUpdateAfterClear {
		f.waitingForUpdateAfterClear = false
		if f.clearTimer.Stop() {
			keys := make(map[string]struct{}, len(records))
			for _, r := range records {
				keys[r.Id] = struct{}{}
			}
			log.Ctx(ctx).Debug().
				Uint64("server-version", serverVersion).
				Int("record-count", len(records)).
				Str("id", f.id).Msg("processing failover")
			f.parent.ProcessFailover(ctx, keys)
		} else {
			log.Ctx(ctx).Debug().
				Uint64("server-version", serverVersion).
				Int("record-count", len(records)).
				Str("id", f.id).Msg("received update after timeout")
		}
	}
	f.parent.UpdateRecords(ctx, serverVersion, records)
}

type syncerWrapper struct {
	clientHandler            func() databroker.DataBrokerServiceClient
	onInitialSyncDoneHandler func()
	deleteAllRecordsHandler  func(context.Context)
	updateHandler            func(context.Context, uint64, []*databroker.Record)
	processFailoverHandler   func(context.Context, map[string]struct{})
}

var _ FailoverTolerantSyncerHandler = (*syncerWrapper)(nil)

// DeleteAllRecords implements [FailoverTolerantSyncerHandler].
func (sw *syncerWrapper) DeleteAllRecords(ctx context.Context) {
	sw.deleteAllRecordsHandler(ctx)
}

// OnInitialSyncDone implements [FailoverTolerantSyncerHandler].
func (sw *syncerWrapper) OnInitialSyncDone() {
	sw.onInitialSyncDoneHandler()
}

// ProcessFailover implements [FailoverTolerantSyncerHandler].
func (sw *syncerWrapper) ProcessFailover(ctx context.Context, restoredRecordIDs map[string]struct{}) {
	sw.processFailoverHandler(ctx, restoredRecordIDs)
}

// GetDataBrokerServiceClient implements [FailoverTolerantSyncerHandler].
func (sw *syncerWrapper) GetDataBrokerServiceClient() databroker.DataBrokerServiceClient {
	return sw.clientHandler()
}

// UpdateRecords implements [FailoverTolerantSyncerHandler].
func (sw *syncerWrapper) UpdateRecords(ctx context.Context, serverVersion uint64, records []*databroker.Record) {
	sw.updateHandler(ctx, serverVersion, records)
}
