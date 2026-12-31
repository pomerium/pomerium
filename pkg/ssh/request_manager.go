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

	"github.com/pomerium/pomerium/internal/telemetry"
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
	params   *session.StreamAccessRequestParams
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
	mu         sync.Mutex
	requests   map[string]accessRequestCacheEntry
	incoming   *lru.Cache[string, struct{}]
	tombstones *lru.Cache[string, struct{}]
}

func newAccessRequestCache() *accessRequestCache {
	incoming, _ := lru.New[string, struct{}](256)
	tombstones, _ := lru.New[string, struct{}](256)
	return &accessRequestCache{
		requests:   map[string]accessRequestCacheEntry{},
		incoming:   incoming,
		tombstones: tombstones,
	}
}

func (c *accessRequestCache) Add(requestID string, request *session.StreamAccessRequest, local bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.requests[requestID]; ok {
		panic("bug: access request added twice")
	}
	c.incoming.Remove(requestID)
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
			c.deleteLocked(id)
		}
	}
	return deleted
}

func (c *accessRequestCache) Delete(requestID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deleteLocked(requestID)
}

func (c *accessRequestCache) deleteLocked(requestID string) {
	delete(c.requests, requestID)
	c.tombstones.Add(requestID, struct{}{})
}

func (c *accessRequestCache) Get(requestID string) (accessRequestCacheEntry /*active*/, bool /*seenBefore*/, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.requests[requestID]
	if !ok {
		if c.tombstones.Contains(requestID) {
			return accessRequestCacheEntry{}, false, true
		}
		if found, _ := c.incoming.ContainsOrAdd(requestID, struct{}{}); found {
			return accessRequestCacheEntry{}, false, true
		}
		return accessRequestCacheEntry{}, false, false
	}
	return e, ok, false
}

func (c *accessRequestCache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.requests)
}

type localWaitingStreams struct {
	mu                    sync.Mutex
	requestsByID          map[string]*inflightAccessRequest
	requestIDsBySessionID map[string]map[string]struct{}
}

func newLocalWaitingStreams() *localWaitingStreams {
	return &localWaitingStreams{
		requestsByID:          map[string]*inflightAccessRequest{},
		requestIDsBySessionID: map[string]map[string]struct{}{},
	}
}

func (l *localWaitingStreams) Add(requestID string, req *inflightAccessRequest) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.requestsByID[requestID]; exists {
		return false
	}
	l.requestsByID[requestID] = req
	if requestIDs, ok := l.requestIDsBySessionID[req.params.SessionId]; ok {
		requestIDs[requestID] = struct{}{}
	} else {
		l.requestIDsBySessionID[req.params.SessionId] = map[string]struct{}{requestID: {}}
	}
	return true
}

func (l *localWaitingStreams) Delete(requestID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	req, ok := l.requestsByID[requestID]
	if !ok {
		panic("bug: request id does not exist: " + requestID)
	}
	delete(l.requestIDsBySessionID[req.params.SessionId], requestID)
	if len(l.requestIDsBySessionID[req.params.SessionId]) == 0 {
		delete(l.requestIDsBySessionID, req.params.SessionId)
	}
	delete(l.requestsByID, requestID)
}

func (l *localWaitingStreams) TryLock(requestID string, cb func(req *inflightAccessRequest)) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if req, ok := l.requestsByID[requestID]; ok {
		cb(req)
		return true
	}
	return false
}

func (l *localWaitingStreams) RangeBySessionID(sessionID string, cb func(requestID string, req *inflightAccessRequest) bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	foundAny := false
	for requestID := range l.requestIDsBySessionID[sessionID] {
		if req, ok := l.requestsByID[requestID]; ok {
			foundAny = true
			if !cb(requestID, req) {
				break
			}
		}
	}
	return foundAny
}

func (l *localWaitingStreams) Range(cb func(id string, req *inflightAccessRequest) bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, req := range l.requestsByID {
		if !cb(id, req) {
			break
		}
	}
}

type StreamAccessRequestManager struct {
	telemetryProvider telemetry.Provider
	client            databroker.ClientGetter
	done              chan struct{}

	requestCache        *accessRequestCache
	localWaitingStreams *localWaitingStreams

	startTime          time.Time
	waitForInitialSync chan struct{}
}

var streamAccessRequestTypeURL = protoutil.GetTypeURL(&session.StreamAccessRequest{})

func NewStreamAccessRequestManager(telemetryProvider telemetry.Provider, client databroker.ClientGetter) *StreamAccessRequestManager {
	m := &StreamAccessRequestManager{
		telemetryProvider:   telemetryProvider,
		client:              client,
		done:                make(chan struct{}),
		startTime:           time.Now(),
		requestCache:        newAccessRequestCache(),
		localWaitingStreams: newLocalWaitingStreams(),
		waitForInitialSync:  make(chan struct{}),
	}
	return m
}

func (m *StreamAccessRequestManager) Run(ctx context.Context) error {
	defer close(m.done)
	eg, ctxca := errgroup.WithContext(ctx)
	eg.Go(func() error {
		syncer := NewFailoverTolerantSyncer(
			ctxca,
			"ssh-stream-access-request-syncer",
			m,
			databrokerutil.WithTypeURL(streamAccessRequestTypeURL),
			databrokerutil.WithSyncerTelemetryProvider(m.telemetryProvider),
		)
		return syncer.Run(ctxca)
	})
	err := eg.Wait()
	log.Ctx(ctx).Debug().Err(err).Msg("stream access request syncer exited")
	return err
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
		Str("request-id", recordID).
		Str("cluster-id", params.ClusterId).
		Str("timeout", timeout.String()).
		Logger()

	if _, active, seenBefore := m.requestCache.Get(recordID); active || seenBefore {
		return AccessRequestReply{}, status.Errorf(codes.Internal, "duplicate access request for stream %d", streamID)
	}
	createdC := make(chan struct{}, 1)
	replyC := make(chan AccessRequestReply, 1)

	if !m.localWaitingStreams.Add(recordID, &inflightAccessRequest{
		params:   params,
		createdC: createdC,
		reply:    replyC,
	}) {
		// this should never happen
		return AccessRequestReply{}, status.Errorf(codes.Internal, "duplicate access request for stream %d", streamID)
	}

	lg.Debug().Msg("creating new access request")
	_, putReqErr := m.client.GetDataBrokerServiceClient().Put(streamCtxWithDeadline, &databroker.PutRequest{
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
	})
	if putReqErr != nil {
		if streamCtx.Err() == nil {
			// Databroker returned an error or the request timed out

			// Handle cleanup separately here, since the order of operations in the
			// defer below is important. The stream should be removed from
			// m.localWaitingStreams before the record is deleted, to avoid confusing
			// log messages
			m.localWaitingStreams.Delete(recordID)

			lg.Err(putReqErr).Msg("error creating StreamAccessRequest record")
			return AccessRequestReply{}, status.Errorf(codes.Internal, "error creating access request")
		}

		// The stream was canceled during the request, so the record may or may
		// not have been created.
		lg.Debug().Err(putReqErr).Msg("stream canceled during access request creation")
	}

	defer func() {
		lg.Trace().Err(returnedErr).Msg("clearing local stream")
		m.localWaitingStreams.Delete(recordID)

		lg.Trace().Msg("deleting request databroker record")
		_, err := storage.DeleteDataBrokerRecord(
			context.Background(),
			m.GetDataBrokerServiceClient(),
			streamAccessRequestTypeURL,
			recordID,
		)
		if err != nil && !databroker.IsNotFound(err) {
			// Deleting the record right away might not work if the put request was
			// canceled. If the request ends up created anyway then the syncer will
			// handle deleting it later on
			lg.Err(err).Msg("error deleting StreamAccessRequest databroker record; " +
				"this record may still exist and will not be deleted automatically until it expires")
		}
	}()

	if putReqErr != nil {
		return AccessRequestReply{}, putReqErr
	}

	select {
	case _, ok := <-createdC:
		if ok {
			lg.Info().Msg("ssh: stream access request created")
		} else {
			lg.Info().Msg("ssh: stream access request canceled")
		}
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
			m.localWaitingStreams.TryLock(id, func(req *inflightAccessRequest) {
				log.Ctx(ctx).Warn().
					Str("request-id", id).
					Msg("stream access request denied: local state was reset")
				req.Cancel()
			})
		}
	}
}

// Called by the stream manager when any session has been revoked, to check if
// that session belongs to a stream which is currently waiting on an access
// request.
func (m *StreamAccessRequestManager) OnSessionRevoked(ctx context.Context, sessionID string) {
	m.localWaitingStreams.RangeBySessionID(sessionID, func(requestID string, req *inflightAccessRequest) bool {
		log.Ctx(ctx).Warn().
			Str("request-id", requestID).
			Str("session-id", sessionID).
			Msg("stream access request denied: session was revoked")
		req.Deny(nil)
		return true
	})
}

// OnInitialSyncDone implements [FailoverTolerantSyncerHandler].
func (m *StreamAccessRequestManager) OnInitialSyncDone() {
	close(m.waitForInitialSync)
}

// ProcessFailover implements [FailoverTolerantSyncerHandler].
func (m *StreamAccessRequestManager) ProcessFailover(ctx context.Context, restoredRecordIDs map[string]struct{}) {
	lost := m.requestCache.DeleteAllExcept(restoredRecordIDs)

	if ev := log.Ctx(ctx).Debug(); ev.Enabled() {
		ev.Strs("restored-records", slices.Collect(maps.Keys(restoredRecordIDs))).
			Strs("lost-records", slices.Collect(maps.Keys(lost))).
			Int("remaining-cached-records", m.requestCache.Size()).
			Msg("processing failover")
	}

	m.localWaitingStreams.Range(func(id string, req *inflightAccessRequest) bool {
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
		return true
	})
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
			if cached, active, seenBefore := m.requestCache.Get(record.Id); active {
				if cached.Local {
					if !m.localWaitingStreams.TryLock(record.Id, func(req *inflightAccessRequest) {
						lg.Warn().Msg("stream access request denied: record deleted while the stream is still active")
						req.Cancel()
					}) {
						lg.Trace().Msg("stream access request record deleted for exited local stream")
					}
				} else {
					lg.Trace().Msg("observed stream access request record deleted for non-local stream")
				}
				m.requestCache.Delete(record.Id)
			} else if seenBefore {
				lg.Trace().Msg("observed stream access request record deleted for previously exited stream")
			} else {
				lg.Trace().Msg("observed stream access request record deleted for unknown stream")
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

		if cached, active, seenBefore := m.requestCache.Get(record.Id); active {
			// existing local record
			m.requestCache.Update(record.Id, &req)

			if cached.Local {
				switch req.State {
				case session.StreamAccessRequest_APPROVED, session.StreamAccessRequest_DENIED:
					// the request is approved or denied. check if the stream for this request is
					// still waiting
					if !m.localWaitingStreams.TryLock(record.Id, func(stream *inflightAccessRequest) {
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
					}) {
						lg.Debug().Any("metadata", req.Metadata).Msg("ssh: received access request update for stream that has already exited")
					}
				case session.StreamAccessRequest_PENDING:
					lg.Info().Uint64("server-version", serverVersion).Msg("ssh: access request record updated due to server version change")
				default:
					log.Ctx(ctx).Debug().Str("id", record.Id).Msg("ignoring StreamAccessRequest record with unknown state")
				}
			} else {
				lg.Trace().Str("request-id", record.Id).Msg("ssh: observed access request update for non-local stream")
			}
		} else {
			// new record
			if req.State == session.StreamAccessRequest_PENDING {
				found := m.localWaitingStreams.TryLock(record.Id, func(stream *inflightAccessRequest) {
					// the record is for a local stream
					log.Ctx(ctx).Debug().Str("id", record.Id).Msg("received new pending stream access request")
					m.requestCache.Add(record.Id, &req, true)
					stream.NotifyCreated()
				})
				if !found {
					if !seenBefore {
						// the record is for a nonlocal stream
						log.Ctx(ctx).Debug().Str("id", record.Id).Msg("tracking new non-local access request")
						m.requestCache.Add(record.Id, &req, false)
					} else {
						// the record is for a recently canceled local stream
						log.Ctx(ctx).Debug().Str("id", record.Id).Msg("ignoring access request from canceled local stream")
						_, err := storage.DeleteDataBrokerRecord(
							context.Background(),
							m.GetDataBrokerServiceClient(),
							streamAccessRequestTypeURL,
							record.Id,
						)
						if err != nil {
							lg.Err(err).Msg("error deleting StreamAccessRequest databroker record; " +
								"this record may still exist and will not be deleted automatically until it expires")
						}
					}
				}
			} else {
				log.Ctx(ctx).Debug().
					Str("id", record.Id).
					Str("state", req.State.String()).
					Msg("received a new StreamAccessRequest record with non-pending state")
				m.localWaitingStreams.TryLock(record.Id, func(stream *inflightAccessRequest) {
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
				})
			}
		}
	}
}
