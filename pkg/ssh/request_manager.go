package ssh

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/databrokerutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

type AccessRequestReply struct {
	Approved bool
	Metadata map[string]string
}

type inflightAccessRequest struct {
	createdC chan struct{}
	reply    chan AccessRequestReply
	replied  bool
	created  bool
}

func (r *inflightAccessRequest) Approve(metadata map[string]string) bool {
	if !r.created {
		panic("bug: access request approved before it was created")
	}
	if r.replied {
		return false
	}
	r.replied = true
	r.reply <- AccessRequestReply{Approved: true, Metadata: metadata}
	return true
}

func (r *inflightAccessRequest) Deny(metadata map[string]string) bool {
	if !r.created {
		panic("bug: access request denied before it was created")
	}
	if r.replied {
		return false
	}
	r.replied = true
	r.reply <- AccessRequestReply{Approved: false, Metadata: metadata}
	return true
}

func (r *inflightAccessRequest) Cancel() {
	if !r.created {
		r.created = true
		// close without sending a struct{}{} to signal canceled
		close(r.createdC)
	}
	r.Deny(nil)
}

func (r *inflightAccessRequest) NotifyCreated() {
	if r.created {
		return
	}
	r.created = true
	r.createdC <- struct{}{}
	close(r.createdC)
}

type accessRequestCacheEntry struct {
	Request *session.StreamAccessRequest
	Local   bool // If true, the request is for a stream local to this instance
}

type accessRequestCache struct {
	mu       sync.Mutex
	requests map[string]accessRequestCacheEntry
}

func newAccessRequestCache() *accessRequestCache {
	return &accessRequestCache{
		requests: map[string]accessRequestCacheEntry{},
	}
}

func (c *accessRequestCache) Add(requestID string, request *session.StreamAccessRequest, local bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.requests[requestID]; ok {
		panic("bug: access request added twice")
	}
	c.requests[requestID] = accessRequestCacheEntry{
		Request: request,
		Local:   local,
	}
}

func (c *accessRequestCache) Update(requestID string, request *session.StreamAccessRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.requests[requestID]; ok {
		c.requests[requestID] = accessRequestCacheEntry{
			Request: request,
			Local:   r.Local,
		}
	} else {
		panic("bug: access request does not exist")
	}
}

func (c *accessRequestCache) DeleteAllExcept(keep map[string]struct{}) (deleted map[string]accessRequestCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	deleted = make(map[string]accessRequestCacheEntry)
	for id, v := range c.requests {
		if _, ok := keep[id]; !ok {
			deleted[id] = v
			delete(c.requests, id)
		}
	}
	return deleted
}

func (c *accessRequestCache) Delete(requestID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.requests, requestID)
}

func (c *accessRequestCache) Get(requestID string) (accessRequestCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.requests[requestID]
	return e, ok
}

func (c *accessRequestCache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.requests)
}

type StreamAccessRequestManager struct {
	client databroker.ClientGetter
	done   chan struct{}

	requestCache           *accessRequestCache
	recentlySeenRequestIDs *lru.Cache[string, struct{}]

	localWaitingStreamsMu sync.Mutex
	localWaitingStreams   map[string]*inflightAccessRequest

	startTime          time.Time
	waitForInitialSync chan struct{}
}

var streamAccessRequestTypeURL = protoutil.GetTypeURL(&session.StreamAccessRequest{})

func NewStreamAccessRequestManager(ctx context.Context, client databroker.ClientGetter) *StreamAccessRequestManager {
	cache, _ := lru.New[string, struct{}](256)
	m := &StreamAccessRequestManager{
		client:                 client,
		localWaitingStreams:    map[string]*inflightAccessRequest{},
		done:                   make(chan struct{}),
		startTime:              time.Now(),
		requestCache:           newAccessRequestCache(),
		recentlySeenRequestIDs: cache,
		waitForInitialSync:     make(chan struct{}),
	}

	eg, ctxca := errgroup.WithContext(ctx)

	eg.Go(func() error {
		syncer := NewFailoverTolerantSyncer(
			ctxca,
			"ssh-stream-access-request-syncer",
			m,
			databrokerutil.WithTypeURL(streamAccessRequestTypeURL),
		)
		return syncer.Run(ctxca)
	})
	go func() {
		defer close(m.done)
		err := eg.Wait()
		log.Ctx(ctx).Debug().Err(err).Msg("stream access request syncer exited")
	}()
	return m
}

func (m *StreamAccessRequestManager) DoRequest(streamCtx context.Context, timeout time.Duration, params *session.StreamAccessRequestParams) (returnedReply AccessRequestReply, returnedErr error) {
	streamID := params.StreamId
	recordID := fmt.Sprintf("%x", streamID)

	now := time.Now()
	deadline := now.Add(timeout)
	streamCtxWithDeadline, ca := context.WithDeadline(streamCtx, deadline)
	defer ca()

	select {
	case <-m.waitForInitialSync:
	case <-m.done:
		return AccessRequestReply{}, status.Errorf(codes.Unavailable, "server stopped")
	case <-streamCtxWithDeadline.Done():
		return AccessRequestReply{}, status.Errorf(codes.Unavailable, "timed out waiting for databroker sync")
	}

	lg := log.Ctx(streamCtx).With().
		Str("protocol", params.Protocol).
		Str("session-id", params.SessionId).
		Str("user-id", params.UserId).
		Uint64("stream-id", params.StreamId).
		Str("cluster-id", params.ClusterId).
		Str("timeout", timeout.String()).
		Logger()

	if _, ok := m.requestCache.Get(recordID); ok {
		return AccessRequestReply{}, status.Errorf(codes.Internal, "duplicate access request for stream %d", streamID)
	}

	m.localWaitingStreamsMu.Lock()

	if _, ok := m.localWaitingStreams[recordID]; ok {
		// this should never happen
		m.localWaitingStreamsMu.Unlock()
		return AccessRequestReply{}, status.Errorf(codes.Internal, "duplicate access request for stream %d", streamID)
	}

	createdC := make(chan struct{}, 1)
	replyC := make(chan AccessRequestReply, 1)

	m.localWaitingStreams[recordID] = &inflightAccessRequest{
		createdC: createdC,
		reply:    replyC,
	}

	m.localWaitingStreamsMu.Unlock()

	lg.Debug().Msg("creating new access request")
	if _, err := m.client.GetDataBrokerServiceClient().Put(streamCtxWithDeadline, &databroker.PutRequest{
		Records: []*databroker.Record{
			{
				Type: streamAccessRequestTypeURL,
				Id:   recordID,
				Data: protoutil.NewAny(&session.StreamAccessRequest{
					Params:    params,
					CreatedAt: timestamppb.New(now),
					ExpiresAt: timestamppb.New(deadline),
					State:     session.StreamAccessRequest_PENDING,
				}),
			},
		},
	}); err != nil {
		// Handle cleanup separately here, since the order of operations in the
		// defer below is important. The stream should be removed from
		// m.localWaitingStreams before the record is deleted, to avoid confusing
		// log messages
		m.localWaitingStreamsMu.Lock()
		delete(m.localWaitingStreams, recordID)
		m.localWaitingStreamsMu.Unlock()

		lg.Err(err).Msg("error creating StreamAccessRequest record")
		return AccessRequestReply{}, status.Errorf(codes.Internal, "error creating access request")
	}

	var requestWasCreated bool

	defer func() {
		m.localWaitingStreamsMu.Lock()
		lg.Trace().Err(returnedErr).Msg("clearing local stream")
		delete(m.localWaitingStreams, recordID)
		m.localWaitingStreamsMu.Unlock()

		if !requestWasCreated {
			lg.Trace().Msg("request was never created, nothing to delete")
			return
		}

		lg.Trace().Msg("deleting request databroker record")
		_, err := storage.DeleteDataBrokerRecord(
			context.Background(),
			m.GetDataBrokerServiceClient(),
			streamAccessRequestTypeURL,
			recordID,
		)
		if err != nil && !databroker.IsNotFound(err) {
			lg.Err(err).Msg("error deleting StreamAccessRequest databroker record; " +
				"this record may still exist and will not be deleted automatically until it expires")
		}
	}()

	select {
	case _, ok := <-createdC:
		if ok {
			lg.Info().Msg("ssh: stream access request created")
		} else {
			lg.Info().Msg("ssh: stream access request canceled")
		}
		requestWasCreated = true
	case <-m.done:
		lg.Info().Msg("ssh: stream access request canceled due to shutdown")
		return AccessRequestReply{}, status.Error(codes.Canceled, "server shutting down")
	case <-streamCtxWithDeadline.Done():
		err := status.FromContextError(context.Cause(streamCtxWithDeadline)).Err()
		lg.Err(err).Msg("ssh: timed out waiting for stream access request to be created")
		return AccessRequestReply{}, err
	}

	for {
		select {
		case <-m.done:
			lg.Info().Msg("ssh: stream access request canceled due to shutdown")
			return AccessRequestReply{}, status.Error(codes.Canceled, "server shutting down")
		case <-streamCtxWithDeadline.Done():
			cause := context.Cause(streamCtxWithDeadline)
			if errors.Is(cause, context.DeadlineExceeded) {
				lg.Info().Msg("ssh: stream access request denied (request expired)")
				return AccessRequestReply{}, status.Error(codes.DeadlineExceeded, "access request expired")
			}
			lg.Info().Err(cause).Msg("ssh: stream access request denied (canceled)")
			return AccessRequestReply{}, status.FromContextError(cause).Err()
		case reply := <-replyC:
			return reply, nil
		}
	}
}

// DeleteAllRecords implements [FailoverTolerantSyncerHandler].
func (m *StreamAccessRequestManager) DeleteAllRecords(ctx context.Context) {
	log.Ctx(ctx).Debug().
		Msg("deleting all access requests")
	deleted := m.requestCache.DeleteAllExcept(nil)
	for id, req := range deleted {
		if req.Local {
			m.localWaitingStreamsMu.Lock()
			if req, ok := m.localWaitingStreams[id]; ok {
				log.Ctx(ctx).Warn().
					Str("request-id", id).
					Msg("stream access request denied: local state was reset")
				req.Cancel()
			}
			m.localWaitingStreamsMu.Unlock()
		}
	}
}

// OnInitialSyncDone implements [FailoverTolerantSyncerHandler].
func (m *StreamAccessRequestManager) OnInitialSyncDone() {
	close(m.waitForInitialSync)
}

// ProcessFailover implements [FailoverTolerantSyncerHandler].
func (m *StreamAccessRequestManager) ProcessFailover(ctx context.Context, restoredRecordIDs map[string]struct{}) {
	m.localWaitingStreamsMu.Lock()
	defer m.localWaitingStreamsMu.Unlock()

	lost := m.requestCache.DeleteAllExcept(restoredRecordIDs)

	if ev := log.Ctx(ctx).Debug(); ev.Enabled() {
		ev.Strs("restored-records", slices.Collect(maps.Keys(restoredRecordIDs))).
			Strs("lost-records", slices.Collect(maps.Keys(lost))).
			Int("remaining-cached-records", m.requestCache.Size()).
			Msg("processing failover")
	}

	for id, req := range m.localWaitingStreams {
		if _, wasDeleted := lost[id]; wasDeleted {
			// request was previously synced, but then lost
			log.Ctx(ctx).Warn().
				Str("request-id", id).
				Msg("stream access request denied: request record was lost during databroker failover")
			req.Cancel()
		} else if _, wasRestored := restoredRecordIDs[id]; !wasRestored {
			// Request was possibly created, but never received by the syncer, and
			// then was lost. This can happen if the Put request goes through just
			// before failover occurs.
			log.Ctx(ctx).Warn().
				Str("request-id", id).
				Msg("stream access request denied: request record failed to create due to databroker failover")
			// TODO attempt to recreate it?
			req.Cancel()
		}
	}
}

// GetDataBrokerServiceClient implements [databrokerutil.SyncerHandler].
func (m *StreamAccessRequestManager) GetDataBrokerServiceClient() databroker.DataBrokerServiceClient {
	return m.client.GetDataBrokerServiceClient()
}

// UpdateRecords implements [databrokerutil.SyncerHandler].
func (m *StreamAccessRequestManager) UpdateRecords(ctx context.Context, serverVersion uint64, records []*databroker.Record) {
	for _, record := range records {
		var req session.StreamAccessRequest
		if err := record.GetData().UnmarshalTo(&req); err != nil {
			log.Ctx(ctx).Error().Str("id", record.Id).Err(err).Msg("StreamAccessRequest record is invalid; ignoring")
			continue
		}
		lg := log.Ctx(ctx).With().
			Uint64("server-version", serverVersion).
			Uint64("record-version", record.Version).
			Str("request-id", record.Id).
			Str("cluster-id", req.Params.ClusterId).
			Str("session-id", req.Params.SessionId).
			Str("user-id", req.Params.UserId).
			Str("state", req.State.String()).
			Logger()
		lg.Trace().Msg("received StreamAccessRequest record update")
		if record.DeletedAt != nil {
			// Observing a record delete should update its recentness in the cache,
			// since the record could have a long configured TTL
			found, _ := m.recentlySeenRequestIDs.ContainsOrAdd(record.Id, struct{}{})
			if cached, ok := m.requestCache.Get(record.Id); ok {
				if cached.Local {
					m.localWaitingStreamsMu.Lock()
					if req, ok := m.localWaitingStreams[record.Id]; ok {
						lg.Warn().Msg("stream access request denied: record deleted while the stream is still active")
						req.Cancel()
					} else {
						lg.Trace().Msg("stream access request record deleted for exited local stream")
					}
					m.localWaitingStreamsMu.Unlock()
				} else {
					lg.Trace().Msg("observed stream access request record deleted for non-local stream")
				}
				m.requestCache.Delete(record.Id)
			} else {
				if found {
					lg.Trace().Msg("observed stream access request record deleted for previously exited stream")
				} else {
					lg.Trace().Msg("observed stream access request record deleted for unknown stream")
				}
			}
			continue
		} else if req.ExpiresAt.AsTime().Before(m.startTime) {
			// if the request expired before the server started but it is not deleted,
			// the record is stale and was probably left over from a previous instance
			// that was killed or if there was a databroker connection error, so try
			// to delete it
			lg.Debug().Str("expired-at", req.ExpiresAt.String()).
				Msg("garbage-collecting stale StreamAccessRequest databroker record")
			_, _ = storage.DeleteDataBrokerRecord(
				context.Background(),
				m.GetDataBrokerServiceClient(),
				streamAccessRequestTypeURL,
				record.Id,
			)
			continue
		}

		if cached, ok := m.requestCache.Get(record.Id); ok {
			// existing local record
			m.recentlySeenRequestIDs.Add(record.Id, struct{}{})
			m.requestCache.Update(record.Id, &req)

			if cached.Local {
				m.localWaitingStreamsMu.Lock()

				switch req.State {
				case session.StreamAccessRequest_APPROVED, session.StreamAccessRequest_DENIED:
					// the request is approved or denied. check if the stream for this request is
					// still waiting
					if stream, ok := m.localWaitingStreams[record.Id]; ok {
						if req.State == session.StreamAccessRequest_APPROVED {
							// Check if the request is expired or if it was modified after the expiration time
							if exp := req.ExpiresAt.AsTime(); exp.Before(time.Now()) || record.ModifiedAt.AsTime().After(exp) {
								if stream.Deny(req.Metadata) {
									lg.Warn().Any("metadata", req.Metadata).Msg("ssh: stream access request denied: approved after request expired")
								} else {
									lg.Debug().Any("metadata", req.Metadata).Msg("ssh: stream access request was already resolved, nothing to do")
								}
							} else {
								if stream.Approve(req.Metadata) {
									lg.Info().Any("metadata", req.Metadata).Msg("ssh: stream access request approved")
								} else {
									lg.Debug().Any("metadata", req.Metadata).Msg("ssh: stream access request was already resolved, nothing to do")
								}
							}
						} else {
							if stream.Deny(req.Metadata) {
								lg.Info().Any("metadata", req.Metadata).Msg("ssh: stream access request denied")
							} else {
								lg.Debug().Any("metadata", req.Metadata).Msg("ssh: stream access request was already resolved, nothing to do")
							}
						}
					} else {
						lg.Debug().Any("metadata", req.Metadata).Msg("ssh: received access request update for stream that has already exited")
					}
				case session.StreamAccessRequest_PENDING:
					lg.Info().Uint64("server-version", serverVersion).Msg("ssh: access request record updated due to server version change")
				default:
					log.Ctx(ctx).Debug().Str("id", record.Id).Msg("ignoring StreamAccessRequest record with unknown state")
				}

				m.localWaitingStreamsMu.Unlock()
			} else {
				lg.Trace().Str("request-id", record.Id).Msg("ssh: observed access request update for non-local stream")
			}
		} else {
			// new record
			if req.State == session.StreamAccessRequest_PENDING {
				if found, _ := m.recentlySeenRequestIDs.ContainsOrAdd(record.Id, struct{}{}); found {
					log.Ctx(ctx).Debug().Str("id", record.Id).Msg("ignoring update for stale access request record")
					continue
				}

				m.localWaitingStreamsMu.Lock()

				if stream, ok := m.localWaitingStreams[record.Id]; ok {
					// the record is for a local stream
					log.Ctx(ctx).Debug().Str("id", record.Id).Msg("received new pending stream access request")
					m.requestCache.Add(record.Id, &req, true)
					stream.NotifyCreated()
				} else {
					// the record is for a nonlocal stream
					log.Ctx(ctx).Debug().Str("id", record.Id).Msg("tracking new non-local access request")
					m.requestCache.Add(record.Id, &req, false)
				}

				m.localWaitingStreamsMu.Unlock()
			} else {
				log.Ctx(ctx).Debug().
					Str("id", record.Id).
					Str("state", req.State.String()).
					Msg("received a new StreamAccessRequest record with non-pending state")
				m.localWaitingStreamsMu.Lock()
				if stream, ok := m.localWaitingStreams[record.Id]; ok {
					// If we lost record updates between the time the record was created
					// and now, then cancel the request regardless of the current state.
					// The request must be initially observed in the Pending state before
					// it can be acted on.
					// Alternatively, we did observe the request in the Pending state,
					// but it was a recently seen request ID meaning either the request
					// was duplicated for some reason or an old record version was synced
					// due to data loss.
					log.Ctx(ctx).Warn().
						Str("id", record.Id).
						Msg("canceling stream access request due to internal data loss or duplicate request ID")
					stream.Cancel()
				}
				m.localWaitingStreamsMu.Unlock()
			}
		}
	}
}
