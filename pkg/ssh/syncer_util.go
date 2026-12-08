package ssh

import (
	"context"
	"time"

	"github.com/pomerium/pomerium/pkg/databrokerutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

const defaultClearTimeout = 5 * time.Second

type FailoverTolerantSyncerHandler interface {
	OnInitialSyncDone()
	DeleteAllRecords(ctx context.Context)
	UpdateRecords(ctx context.Context, serverVersion uint64, records []*databroker.Record)
	GetDataBrokerServiceClient() databroker.DataBrokerServiceClient
	ProcessFailover(ctx context.Context, restoredRecordIds map[string]struct{})
}

type FailoverTolerantSyncer struct {
	parent                     FailoverTolerantSyncerHandler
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
		clearTimeout: defaultClearTimeout,
	}, options...)
}

// ClearRecords implements [databrokerutil.SyncerHandler].
func (f *FailoverTolerantSyncer) ClearRecords(ctx context.Context) {
	if !f.initialSyncDone {
		f.initialSyncDone = true
		f.parent.OnInitialSyncDone()
		return
	}
	f.waitingForUpdateAfterClear = true
	f.clearTimer = time.AfterFunc(f.clearTimeout, func() {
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
			f.parent.ProcessFailover(ctx, keys)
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
func (sw *syncerWrapper) ProcessFailover(ctx context.Context, restoredRecordIds map[string]struct{}) {
	sw.processFailoverHandler(ctx, restoredRecordIds)
}

// GetDataBrokerServiceClient implements [FailoverTolerantSyncerHandler].
func (sw *syncerWrapper) GetDataBrokerServiceClient() databroker.DataBrokerServiceClient {
	return sw.clientHandler()
}

// UpdateRecords implements [FailoverTolerantSyncerHandler].
func (sw *syncerWrapper) UpdateRecords(ctx context.Context, serverVersion uint64, records []*databroker.Record) {
	sw.updateHandler(ctx, serverVersion, records)
}
