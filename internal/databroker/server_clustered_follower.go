package databroker

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/cenkalti/backoff/v4"
	"github.com/rs/zerolog"
	oteltrace "go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/telemetry"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	registrypb "github.com/pomerium/pomerium/pkg/grpc/registry"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/health"
)

var (
	errClusteredFollowerServerStopped = status.Error(codes.Canceled, "stopped")
	errClusteredFollowerNeedsReset    = status.Error(codes.Aborted, "needs reset")
)

type clusteredFollowerServer struct {
	telemetry telemetry.Component
	leaderCC  grpc.ClientConnInterface
	leader    Server
	local     Server

	cancelCtx        context.Context
	cancel           context.CancelCauseFunc
	done             chan struct{}
	extraHealthAttrs []health.Attr

	initialSyncDone atomic.Bool
}

type FollowerOptions struct {
	extraHealthAttrs []health.Attr
}

func (o *FollowerOptions) Apply(opts ...FollowerOption) {
	for _, opt := range opts {
		opt(o)
	}
}

type FollowerOption func(o *FollowerOptions)

func WithFollowerHealthAttrs(attrs ...health.Attr) FollowerOption {
	return func(o *FollowerOptions) {
		o.extraHealthAttrs = attrs
	}
}

// NewClusteredFollowerServer creates a new clustered follower databroker
// server. A clustered follower server forwards all requests to a leader
// databroker via the passed client connection.
func NewClusteredFollowerServer(tracerProvider oteltrace.TracerProvider, local Server, leaderCC grpc.ClientConnInterface, opts ...FollowerOption) Server {
	options := &FollowerOptions{}
	options.Apply(opts...)
	srv := &clusteredFollowerServer{
		telemetry:        *telemetry.NewComponent(tracerProvider, zerolog.DebugLevel, "databroker-clustered-follower-server"),
		leaderCC:         leaderCC,
		leader:           NewForwardingServer(leaderCC),
		local:            local,
		done:             make(chan struct{}, 1),
		extraHealthAttrs: options.extraHealthAttrs,
	}
	srv.cancelCtx, srv.cancel = context.WithCancelCause(context.Background())
	go srv.run(srv.cancelCtx)
	return srv
}

func (srv *clusteredFollowerServer) AcquireLease(ctx context.Context, req *databrokerpb.AcquireLeaseRequest) (res *databrokerpb.AcquireLeaseResponse, err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.AcquireLease(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) Clear(ctx context.Context, req *emptypb.Empty) (res *databrokerpb.ClearResponse, err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.Clear(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) Get(ctx context.Context, req *databrokerpb.GetRequest) (res *databrokerpb.GetResponse, err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.Get(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) GetCheckpoint(ctx context.Context, req *databrokerpb.GetCheckpointRequest) (res *databrokerpb.GetCheckpointResponse, err error) {
	return srv.local.GetCheckpoint(ctx, req)
}

func (srv *clusteredFollowerServer) List(ctx context.Context, req *registrypb.ListRequest) (res *registrypb.ServiceList, err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.List(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ListLeases(ctx context.Context, req *databrokerpb.ListLeasesRequest) (res *databrokerpb.ListLeasesResponse, err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.ListLeases(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ListTypes(ctx context.Context, req *emptypb.Empty) (res *databrokerpb.ListTypesResponse, err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.ListTypes(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) Patch(ctx context.Context, req *databrokerpb.PatchRequest) (res *databrokerpb.PatchResponse, err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.Patch(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) Put(ctx context.Context, req *databrokerpb.PutRequest) (res *databrokerpb.PutResponse, err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.Put(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) Query(ctx context.Context, req *databrokerpb.QueryRequest) (res *databrokerpb.QueryResponse, err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.Query(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ReleaseLease(ctx context.Context, req *databrokerpb.ReleaseLeaseRequest) (res *emptypb.Empty, err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.ReleaseLease(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) RenewLease(ctx context.Context, req *databrokerpb.RenewLeaseRequest) (res *emptypb.Empty, err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.RenewLease(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) Report(ctx context.Context, req *registrypb.RegisterRequest) (res *registrypb.RegisterResponse, err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.Report(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ServerInfo(ctx context.Context, req *emptypb.Empty) (res *databrokerpb.ServerInfoResponse, err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.ServerInfo(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) SetCheckpoint(_ context.Context, _ *databrokerpb.SetCheckpointRequest) (*databrokerpb.SetCheckpointResponse, error) {
	return nil, databrokerpb.ErrSetCheckpointNotSupported
}

func (srv *clusteredFollowerServer) GetOptions(ctx context.Context, req *databrokerpb.GetOptionsRequest) (res *databrokerpb.GetOptionsResponse, err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.GetOptions(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) SetOptions(ctx context.Context, req *databrokerpb.SetOptionsRequest) (res *databrokerpb.SetOptionsResponse, err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.SetOptions(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) Sync(req *databrokerpb.SyncRequest, stream grpc.ServerStreamingServer[databrokerpb.SyncResponse]) error {
	return srv.invokeReadOnly(stream.Context(), func(handler Server) error {
		return grpcutil.HandleServerStreamingServerWithContext(srv.cancelCtx, stream, func(stream grpc.ServerStreamingServer[databrokerpb.SyncResponse]) error {
			return handler.Sync(req, stream)
		})
	})
}

func (srv *clusteredFollowerServer) SyncLatest(req *databrokerpb.SyncLatestRequest, stream grpc.ServerStreamingServer[databrokerpb.SyncLatestResponse]) error {
	return srv.invokeReadOnly(stream.Context(), func(handler Server) error {
		return grpcutil.HandleServerStreamingServerWithContext(srv.cancelCtx, stream, func(stream grpc.ServerStreamingServer[databrokerpb.SyncLatestResponse]) error {
			return handler.SyncLatest(req, stream)
		})
	})
}

func (srv *clusteredFollowerServer) Watch(req *registrypb.ListRequest, stream grpc.ServerStreamingServer[registrypb.ServiceList]) error {
	return srv.invokeReadOnly(stream.Context(), func(handler Server) error {
		return grpcutil.HandleServerStreamingServerWithContext(srv.cancelCtx, stream, func(stream grpc.ServerStreamingServer[registrypb.ServiceList]) error {
			return handler.Watch(req, stream)
		})
	})
}

// config methods

func (srv *clusteredFollowerServer) CreateKeyPair(ctx context.Context, req *connect.Request[configpb.CreateKeyPairRequest]) (res *connect.Response[configpb.CreateKeyPairResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.CreateKeyPair(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) CreatePolicy(ctx context.Context, req *connect.Request[configpb.CreatePolicyRequest]) (res *connect.Response[configpb.CreatePolicyResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.CreatePolicy(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) CreateRoute(ctx context.Context, req *connect.Request[configpb.CreateRouteRequest]) (res *connect.Response[configpb.CreateRouteResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.CreateRoute(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) CreateServiceAccount(ctx context.Context, req *connect.Request[configpb.CreateServiceAccountRequest]) (res *connect.Response[configpb.CreateServiceAccountResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.CreateServiceAccount(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) DeleteKeyPair(ctx context.Context, req *connect.Request[configpb.DeleteKeyPairRequest]) (res *connect.Response[configpb.DeleteKeyPairResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.DeleteKeyPair(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) DeletePolicy(ctx context.Context, req *connect.Request[configpb.DeletePolicyRequest]) (res *connect.Response[configpb.DeletePolicyResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.DeletePolicy(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) DeleteRoute(ctx context.Context, req *connect.Request[configpb.DeleteRouteRequest]) (res *connect.Response[configpb.DeleteRouteResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.DeleteRoute(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) DeleteServiceAccount(ctx context.Context, req *connect.Request[configpb.DeleteServiceAccountRequest]) (res *connect.Response[configpb.DeleteServiceAccountResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.DeleteServiceAccount(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) GetKeyPair(ctx context.Context, req *connect.Request[configpb.GetKeyPairRequest]) (res *connect.Response[configpb.GetKeyPairResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.GetKeyPair(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) GetPolicy(ctx context.Context, req *connect.Request[configpb.GetPolicyRequest]) (res *connect.Response[configpb.GetPolicyResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.GetPolicy(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) GetRoute(ctx context.Context, req *connect.Request[configpb.GetRouteRequest]) (res *connect.Response[configpb.GetRouteResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.GetRoute(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) GetServerInfo(ctx context.Context, req *connect.Request[configpb.GetServerInfoRequest]) (res *connect.Response[configpb.GetServerInfoResponse], err error) {
	return srv.local.GetServerInfo(ctx, req)
}

func (srv *clusteredFollowerServer) GetServiceAccount(ctx context.Context, req *connect.Request[configpb.GetServiceAccountRequest]) (res *connect.Response[configpb.GetServiceAccountResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.GetServiceAccount(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) GetSettings(ctx context.Context, req *connect.Request[configpb.GetSettingsRequest]) (res *connect.Response[configpb.GetSettingsResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.GetSettings(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ListAvailableLogFields(ctx context.Context, req *connect.Request[configpb.ListAvailableLogFieldsRequest]) (res *connect.Response[configpb.ListAvailableLogFieldsResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.ListAvailableLogFields(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ListKeyPairs(ctx context.Context, req *connect.Request[configpb.ListKeyPairsRequest]) (res *connect.Response[configpb.ListKeyPairsResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.ListKeyPairs(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ListPolicies(ctx context.Context, req *connect.Request[configpb.ListPoliciesRequest]) (res *connect.Response[configpb.ListPoliciesResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.ListPolicies(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ListRoutes(ctx context.Context, req *connect.Request[configpb.ListRoutesRequest]) (res *connect.Response[configpb.ListRoutesResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.ListRoutes(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ListServiceAccounts(ctx context.Context, req *connect.Request[configpb.ListServiceAccountsRequest]) (res *connect.Response[configpb.ListServiceAccountsResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.ListServiceAccounts(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) ListSettings(ctx context.Context, req *connect.Request[configpb.ListSettingsRequest]) (res *connect.Response[configpb.ListSettingsResponse], err error) {
	err = srv.invokeReadOnly(ctx, func(handler Server) error {
		var err error
		res, err = handler.ListSettings(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) UpdateKeyPair(ctx context.Context, req *connect.Request[configpb.UpdateKeyPairRequest]) (res *connect.Response[configpb.UpdateKeyPairResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.UpdateKeyPair(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) UpdatePolicy(ctx context.Context, req *connect.Request[configpb.UpdatePolicyRequest]) (res *connect.Response[configpb.UpdatePolicyResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.UpdatePolicy(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) UpdateRoute(ctx context.Context, req *connect.Request[configpb.UpdateRouteRequest]) (res *connect.Response[configpb.UpdateRouteResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.UpdateRoute(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) UpdateServiceAccount(ctx context.Context, req *connect.Request[configpb.UpdateServiceAccountRequest]) (res *connect.Response[configpb.UpdateServiceAccountResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.UpdateServiceAccount(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) UpdateSettings(ctx context.Context, req *connect.Request[configpb.UpdateSettingsRequest]) (res *connect.Response[configpb.UpdateSettingsResponse], err error) {
	err = srv.invokeReadWrite(ctx, func(handler Server) error {
		var err error
		res, err = handler.UpdateSettings(ctx, req)
		return err
	})
	return res, err
}

func (srv *clusteredFollowerServer) Stop() {
	srv.cancel(errClusteredFollowerServerStopped)
	<-srv.done
}

func (srv *clusteredFollowerServer) OnConfigChange(_ context.Context, _ *config.Config) {}

func (srv *clusteredFollowerServer) invokeReadOnly(ctx context.Context, fn func(handler Server) error) error {
	switch databrokerpb.GetIncomingClusterRequestMode(ctx) {
	case databrokerpb.ClusterRequestModeDefault:
		// forward to leader
		return fn(srv.leader)
	case databrokerpb.ClusterRequestModeLeader:
		// not a leader, so error out
		return databrokerpb.ErrNodeIsNotLeader
	case databrokerpb.ClusterRequestModeLocal:
		// send to local
		return fn(srv.local)
	default:
		return databrokerpb.ErrUnknownClusterRequestMode
	}
}

func (srv *clusteredFollowerServer) invokeReadWrite(ctx context.Context, fn func(handler Server) error) error {
	switch databrokerpb.GetIncomingClusterRequestMode(ctx) {
	case databrokerpb.ClusterRequestModeDefault:
		// forward to leader
		return fn(srv.leader)
	case databrokerpb.ClusterRequestModeLeader:
		// not a leader, so error out
		return databrokerpb.ErrNodeIsNotLeader
	case databrokerpb.ClusterRequestModeLocal:
		// not a leader and it's not safe to modify the local, so error out
		return databrokerpb.ErrNodeIsNotLeader
	default:
		return databrokerpb.ErrUnknownClusterRequestMode
	}
}

func (srv *clusteredFollowerServer) setReadyForTraffic() {
	if !srv.initialSyncDone.Load() {
		srv.initialSyncDone.Store(true)
		health.ReportRunning(health.DatabrokerCluster, srv.healthAttrs()...)
	}
}

func (srv *clusteredFollowerServer) run(ctx context.Context) {
	defer func() {
		select {
		case srv.done <- struct{}{}:
		default:
		}
	}()
	b := backoff.NewExponentialBackOff(backoff.WithMaxElapsedTime(0))

	for {
		// attempt to sync
		// the first sync is non-blocking, to ensure startup guarantees
		err := srv.sync(ctx, b, srv.initialSyncDone.Load())
		if err == nil || errors.Is(err, io.EOF) {
			// we've reasonably caught up to the leader when our.server_version == theirs.server_version
			srv.setReadyForTraffic()
			continue
		}

		// if we need to reset, call sync latest and then sync again
		// we dialed a server when our.server_version != theirs.server_version, or our server version is 0.
		if errors.Is(err, errClusteredFollowerNeedsReset) {
			err = srv.syncLatest(ctx, b)
			if err == nil {
				// now that we're reasonably caught up to the leader we can signal we are ready.
				srv.setReadyForTraffic()
				err = srv.sync(ctx, b, true)
			}
		}

		// backoff and retry
		delay := b.NextBackOff()
		log.Ctx(ctx).Error().
			Err(err).
			Dur("delay", delay).
			Msg("databroker-clustered-follower-server: error syncing records")
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (srv *clusteredFollowerServer) healthAttrs() []health.Attr {
	attrs := make([]health.Attr, 0, len(srv.extraHealthAttrs)+1)
	attrs = append(attrs, srv.extraHealthAttrs...)
	return append(attrs, health.StrAttr("member", "follower"))
}

// sync syncs records from the leader and stores them in the local store.
func (srv *clusteredFollowerServer) sync(ctx context.Context, b backoff.BackOff, wait bool) error {
	// run a 3 step conditional pipeline:
	// - sync the latest records
	// - batch the records, track the latest checkpoint and track the latest options
	// - depending on the record type received:
	//   - put the batched records and checkpoint
	// 	 - put the options
	ch1 := make(chan clusteredFollowerServerBatchStepPayload, 1)
	ch2 := make(chan clusteredFollowerServerPutStepPayload)
	eg, egCtx := errgroup.WithContext(ctx)
	eg.Go(func() error { defer close(ch1); return srv.syncStep(egCtx, b, ch1, wait) })
	eg.Go(func() error { defer close(ch2); return srv.batchStep(egCtx, ch1, ch2) })
	eg.Go(func() error { return srv.putStep(egCtx, ch2) })
	return srv.handleSyncError(ctx, eg.Wait())
}

func (srv *clusteredFollowerServer) handleSyncError(ctx context.Context, err error) error {
	// gRPC drops the cancellation cause, so take it from ctx
	if err != nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	return err
}

// syncLatest resets the local store, syncs the latest records from the leader,
// and stores them in the local store.
func (srv *clusteredFollowerServer) syncLatest(ctx context.Context, b backoff.BackOff) error {
	// run a 3 step conditional pipeline:
	// - sync the latest records
	// - batch the records, track the latest checkpoint and track the latest options
	// - depending on the record type received:
	//   - put the batched records and checkpoint
	// 	 - put the options
	ch1 := make(chan clusteredFollowerServerBatchStepPayload, 1)
	ch2 := make(chan clusteredFollowerServerPutStepPayload)
	eg, egCtx := errgroup.WithContext(ctx)
	eg.Go(func() error { defer close(ch1); return srv.syncLatestStep(egCtx, b, ch1) })
	eg.Go(func() error { defer close(ch2); return srv.batchStep(egCtx, ch1, ch2) })
	eg.Go(func() error { return srv.putStep(egCtx, ch2) })
	return srv.handleSyncError(ctx, eg.Wait())
}

// syncStep starts a sync stream and sends records and checkpoints to the
// batch step.
func (srv *clusteredFollowerServer) syncStep(
	ctx context.Context,
	b backoff.BackOff,
	out chan<- clusteredFollowerServerBatchStepPayload,
	wait bool,
) error {
	// get the current checkpoint
	checkpointResponse, err := srv.local.GetCheckpoint(ctx, new(databrokerpb.GetCheckpointRequest))
	if err != nil {
		return fmt.Errorf("error retrieving checkpoint: %w", err)
	} else if checkpointResponse.Checkpoint.ServerVersion == 0 {
		// there is no current checkpoint so we need to reset and call sync
		// latest
		return errClusteredFollowerNeedsReset
	}
	checkpoint := checkpointResponse.Checkpoint

	// cancel the stream if we return
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// start the stream
	client := databrokerpb.NewDataBrokerServiceClient(srv.leaderCC)
	stream, err := client.Sync(ctx, &databrokerpb.SyncRequest{
		ServerVersion: checkpoint.ServerVersion,
		RecordVersion: checkpoint.RecordVersion,
		Wait:          new(wait),
	})
	if err != nil {
		return fmt.Errorf("error starting sync stream: %w", err)
	}

	for {
		res, err := stream.Recv()
		if status.Code(err) == codes.Aborted {
			// this indicates we need to reset and use sync latest to get the
			// latest records
			return errClusteredFollowerNeedsReset
		} else if err != nil {
			return fmt.Errorf("error receiving sync message: %w", err)
		}

		b.Reset()

		payload := clusteredFollowerServerBatchStepPayload{}
		switch res := res.Response.(type) {
		case *databrokerpb.SyncResponse_Record:
			// clone the checkpoint to avoid a data race from the next step
			checkpoint = proto.CloneOf(checkpoint)
			checkpoint.RecordVersion = max(checkpoint.RecordVersion, res.Record.Version)
			payload.checkpoint = checkpoint
			payload.record = res.Record
		case *databrokerpb.SyncResponse_Options:
			payload.options = res.Options
		}

		// send the batch payload
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case out <- payload:
		}
	}
}

// syncLatestStep starts a sync latest stream and sends records and
// checkpoints to the batch step.
func (srv *clusteredFollowerServer) syncLatestStep(
	ctx context.Context,
	b backoff.BackOff,
	out chan<- clusteredFollowerServerBatchStepPayload,
) error {
	ctx, op := srv.telemetry.Start(ctx, "SyncLatestStep")
	defer op.Complete()

	log.Ctx(ctx).Info().Msg("resyncing")

	// the local records stay in place until the leader's records replace them,
	// so a resync that does not complete never leaves the local store empty
	existing, err := srv.listLocal(ctx)
	if err != nil {
		return op.Failure(fmt.Errorf("error listing existing records: %w", err))
	}

	// a resync that does not complete must be retried, so drop the checkpoint
	// until the leader's is stored
	_, err = srv.local.SetCheckpoint(ctx, &databrokerpb.SetCheckpointRequest{
		Checkpoint: new(databrokerpb.Checkpoint),
	})
	if err != nil {
		return op.Failure(fmt.Errorf("error resetting checkpoint: %w", err))
	}

	send := func(payload clusteredFollowerServerBatchStepPayload) error {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case out <- payload:
			return nil
		}
	}

	// cancel the stream if we return
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// start the stream
	client := databrokerpb.NewDataBrokerServiceClient(srv.leaderCC)
	stream, err := client.SyncLatest(ctx, &databrokerpb.SyncLatestRequest{})
	if err != nil {
		return op.Failure(fmt.Errorf("error starting sync latest stream: %w", err))
	}

	var serverVersion, latestRecordVersion uint64
	cnt := 0
	optCnt := 0
	unchangedCnt := 0
	removedCnt := 0
	for {
		res, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			// this indicates the stream is complete
			break
		} else if err != nil {
			return op.Failure(fmt.Errorf("error receiving sync latest message: %w", err))
		}

		// create a batch payload based on the message
		var payload clusteredFollowerServerBatchStepPayload
		switch res := res.Response.(type) {
		case *databrokerpb.SyncLatestResponse_Record:
			cnt++
			key := localRecordKey{recordType: res.Record.GetType(), recordID: res.Record.GetId()}
			digest, ok := existing.records[key]
			delete(existing.records, key)
			if ok && digest == recordDigest(res.Record) {
				unchangedCnt++
				continue
			}
			payload.record = res.Record
		case *databrokerpb.SyncLatestResponse_Versions:
			// the versions are sent last, so any local record or options the
			// leader did not send no longer exist on the leader
			for key := range existing.records {
				removedCnt++
				err := send(clusteredFollowerServerBatchStepPayload{record: &databrokerpb.Record{
					Type:      key.recordType,
					Id:        key.recordID,
					DeletedAt: timestamppb.Now(),
				}})
				if err != nil {
					return err
				}
			}
			for recordType := range existing.optionTypes {
				err := send(clusteredFollowerServerBatchStepPayload{options: &databrokerpb.TypedOptions{
					TypeURL: recordType,
					Options: new(databrokerpb.Options),
				}})
				if err != nil {
					return err
				}
			}

			serverVersion = res.Versions.ServerVersion
			latestRecordVersion = res.Versions.LatestRecordVersion
			payload.checkpoint = &databrokerpb.Checkpoint{
				ServerVersion: res.Versions.ServerVersion,
				RecordVersion: res.Versions.LatestRecordVersion,
			}
		case *databrokerpb.SyncLatestResponse_Options:
			delete(existing.optionTypes, res.Options.GetTypeURL())
			payload.options = res.Options
		}

		// send the batch payload
		if err := send(payload); err != nil {
			return err
		}
	}

	log.Ctx(ctx).Info().
		Int("record-count", cnt).
		Int("unchanged-record-count", unchangedCnt).
		Int("removed-record-count", removedCnt).
		Int("options-count", optCnt).
		Uint64("server-version", serverVersion).
		Uint64("latest-record-version", latestRecordVersion).
		Msg("synced latest records")

	b.Reset()
	return nil
}

type localRecordKey struct {
	recordType, recordID string
}

type localRecords struct {
	records     map[localRecordKey][sha256.Size]byte
	optionTypes map[string]struct{}
}

// listLocal returns a digest of every record in the local store, and the
// record types that have options.
func (srv *clusteredFollowerServer) listLocal(ctx context.Context) (*localRecords, error) {
	existing := &localRecords{
		records:     make(map[localRecordKey][sha256.Size]byte),
		optionTypes: make(map[string]struct{}),
	}
	err := srv.local.SyncLatest(new(databrokerpb.SyncLatestRequest), &syncLatestReceiver{
		ctx: ctx,
		receive: func(res *databrokerpb.SyncLatestResponse) {
			switch res := res.Response.(type) {
			case *databrokerpb.SyncLatestResponse_Record:
				key := localRecordKey{recordType: res.Record.GetType(), recordID: res.Record.GetId()}
				existing.records[key] = recordDigest(res.Record)
			case *databrokerpb.SyncLatestResponse_Options:
				existing.optionTypes[res.Options.GetTypeURL()] = struct{}{}
			}
		},
	})
	if err != nil {
		return nil, err
	}
	return existing, nil
}

func recordDigest(record *databrokerpb.Record) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(record.GetData().GetTypeUrl()))
	h.Write([]byte{0})
	h.Write(record.GetData().GetValue())
	var digest [sha256.Size]byte
	h.Sum(digest[:0])
	return digest
}

// syncLatestReceiver is an in-process SyncLatest stream that passes each
// response to receive.
type syncLatestReceiver struct {
	grpc.ServerStream
	ctx     context.Context
	receive func(*databrokerpb.SyncLatestResponse)
}

func (r *syncLatestReceiver) Context() context.Context {
	return r.ctx
}

func (r *syncLatestReceiver) Send(res *databrokerpb.SyncLatestResponse) error {
	r.receive(res)
	return nil
}

func (srv *clusteredFollowerServer) batchStep(
	ctx context.Context,
	in <-chan clusteredFollowerServerBatchStepPayload,
	out chan<- clusteredFollowerServerPutStepPayload,
) error {
	var batch clusteredFollowerServerPutStepPayload
	canReceive := true
	canSend := false
	onReceive := func(payload clusteredFollowerServerBatchStepPayload, ok bool) {
		if !ok {
			canReceive = false
			return
		}

		// for the checkpoint we can just overwrite the current value,
		// so still allow receiving
		if payload.checkpoint != nil {
			batch.checkpoint = payload.checkpoint
			canSend = true
		}

		// for records we append to the list until there's a batch of 64, and then we wait
		if payload.record != nil {
			batch.records = append(batch.records, payload.record)
			canReceive, canSend = len(batch.records) < 64, true
		}

		// for options we need to send immediately and pause further reads
		if payload.options != nil {
			batch.options = payload.options
			canReceive, canSend = false, true
		}
	}
	onSend := func() {
		batch.checkpoint = nil
		batch.records = nil
		batch.options = nil
		canReceive, canSend = true, false
	}
	for {
		if canReceive && canSend {
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case payload, ok := <-in:
				onReceive(payload, ok)
			case out <- batch:
				onSend()
			}
		} else if canReceive {
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case payload, ok := <-in:
				onReceive(payload, ok)
			}
		} else if canSend {
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case out <- batch:
				onSend()
			}
		} else {
			return nil
		}
	}
}

func (srv *clusteredFollowerServer) putStep(
	ctx context.Context,
	in <-chan clusteredFollowerServerPutStepPayload,
) error {
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case payload, ok := <-in:
			// if the in channel was closed, just return
			if !ok {
				return nil
			}

			if payload.options != nil {
				if _, err := srv.local.SetOptions(ctx, &databrokerpb.SetOptionsRequest{
					Type:    payload.options.GetTypeURL(),
					Options: payload.options.GetOptions(),
				}); err != nil {
					return err
				}
			}

			// if there are records, put them in the local store
			if len(payload.records) > 0 {
				_, err := srv.local.Put(ctx, &databrokerpb.PutRequest{
					Records: payload.records,
				})
				if err != nil {
					return fmt.Errorf("error storing local records: %w", err)
				}
			}

			// if there is a checkpoint, set it in the local store
			if payload.checkpoint != nil {
				_, err := srv.local.SetCheckpoint(ctx, &databrokerpb.SetCheckpointRequest{
					Checkpoint: payload.checkpoint,
				})
				if err != nil {
					return fmt.Errorf("error setting local checkpoint: %w", err)
				}
			}
		}
	}
}

type clusteredFollowerServerBatchStepPayload struct {
	checkpoint *databrokerpb.Checkpoint
	record     *databrokerpb.Record
	options    *databrokerpb.TypedOptions
}

type clusteredFollowerServerPutStepPayload struct {
	checkpoint *databrokerpb.Checkpoint
	records    []*databrokerpb.Record
	options    *databrokerpb.TypedOptions
}
