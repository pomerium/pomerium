package ssh_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/databroker"
	"github.com/pomerium/pomerium/internal/retry"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/internal/testutil"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/netutil"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/ssh"
	"github.com/pomerium/pomerium/pkg/storage"
)

type wrapperGetter struct {
	client databrokerpb.DataBrokerServiceClient
}

var _ databrokerpb.ClientGetter = wrapperGetter{}

func (g wrapperGetter) GetDataBrokerServiceClient() databrokerpb.DataBrokerServiceClient {
	return g.client
}

func initDatabrokerServer(t *testing.T, server ...databrokerpb.DataBrokerServiceServer) (databrokerpb.DataBrokerServiceClient, databrokerpb.ClientGetter) {
	t.Helper()
	var srv databrokerpb.DataBrokerServiceServer
	if len(server) == 0 {
		srv = databroker.NewBackendServer(telemetry.NewNoopProvider())
	} else {
		srv = server[0]
	}
	cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		s.RegisterService(&databrokerpb.DataBrokerService_ServiceDesc, srv)
	})
	client := databrokerpb.NewDataBrokerServiceClient(cc)
	return client, wrapperGetter{client: client}
}

func newGRPCServer(
	t testing.TB,
	dialOpts ...grpc.DialOption,
) (*grpc.Server, *grpc.ClientConn, func()) {
	t.Helper()

	li, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	s := grpc.NewServer()

	start := func() {
		go func() {
			err := s.Serve(li)
			if errors.Is(err, grpc.ErrServerStopped) {
				err = nil
			}
			require.NoError(t, err)
		}()
		t.Cleanup(func() {
			s.Stop()
		})
	}

	cc, err := grpc.NewClient(li.Addr().String(),
		append([]grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}, dialOpts...)...)
	require.NoError(t, err)
	t.Cleanup(func() {
		cc.Close()
	})

	return s, cc, start
}

func initClusteredDatabrokerServer(t *testing.T) (databrokerpb.DataBrokerServiceClient, databrokerpb.ClientGetter, func()) {
	t.Helper()

	srv1 := databroker.NewBackendServer(telemetry.NewNoopProvider())
	srv2 := databroker.NewBackendServer(telemetry.NewNoopProvider())
	srv3 := databroker.NewBackendServer(telemetry.NewNoopProvider())

	grpcSrv1, cc1, start1 := newGRPCServer(t)
	grpcSrv2, cc2, start2 := newGRPCServer(t)
	grpcSrv3, cc3, start3 := newGRPCServer(t)

	cfg := config.New(config.NewDefaultOptions())
	ports, err := netutil.AllocatePorts(3)
	require.NoError(t, err)

	cfg.Options.DataBroker.ClusterNodes = config.DataBrokerClusterNodes{
		{
			ID:          "databroker-1",
			GRPCAddress: "http://" + cc1.Target(),
			RaftAddress: null.StringFrom(fmt.Sprintf("127.0.0.1:%s", ports[0])),
		},
		{
			ID:          "databroker-2",
			GRPCAddress: "http://" + cc2.Target(),
			RaftAddress: null.StringFrom(fmt.Sprintf("127.0.0.1:%s", ports[1])),
		},
		{
			ID:          "databroker-3",
			GRPCAddress: "http://" + cc3.Target(),
			RaftAddress: null.StringFrom(fmt.Sprintf("127.0.0.1:%s", ports[2])),
		},
	}
	cfg.Options.DataBroker.StorageType = "file"

	cfg1 := cfg.Clone()
	cfg1.Options.DataBroker.ClusterNodeID = null.StringFrom("databroker-1")
	cfg1.Options.DataBroker.ClusterLeaderID = null.StringFrom("databroker-1")
	cfg1.Options.DataBroker.RaftBindAddress = null.StringFrom(fmt.Sprintf("127.0.0.1:%s", ports[0]))
	cfg1.Options.DataBroker.StorageConnectionString = fmt.Sprintf("file://%s/databroker1/data", t.TempDir())
	cfg2 := cfg.Clone()
	cfg2.Options.DataBroker.ClusterNodeID = null.StringFrom("databroker-2")
	cfg2.Options.DataBroker.ClusterLeaderID = null.StringFrom("databroker-1")
	cfg2.Options.DataBroker.RaftBindAddress = null.StringFrom(fmt.Sprintf("127.0.0.1:%s", ports[1]))
	cfg2.Options.DataBroker.StorageConnectionString = fmt.Sprintf("file://%s/databroker2/data", t.TempDir())
	cfg3 := cfg.Clone()
	cfg3.Options.DataBroker.ClusterNodeID = null.StringFrom("databroker-3")
	cfg3.Options.DataBroker.ClusterLeaderID = null.StringFrom("databroker-1")
	cfg3.Options.DataBroker.RaftBindAddress = null.StringFrom(fmt.Sprintf("127.0.0.1:%s", ports[2]))
	cfg3.Options.DataBroker.StorageConnectionString = fmt.Sprintf("file://%s/databroker3/data", t.TempDir())

	clustered1 := databroker.NewClusteredServer(telemetry.NewNoopProvider(), srv1, cfg1.Clone())
	clustered2 := databroker.NewClusteredServer(telemetry.NewNoopProvider(), srv2, cfg2.Clone())
	clustered3 := databroker.NewClusteredServer(telemetry.NewNoopProvider(), srv3, cfg3.Clone())

	grpcSrv1.RegisterService(&databrokerpb.DataBrokerService_ServiceDesc, clustered1)
	grpcSrv2.RegisterService(&databrokerpb.DataBrokerService_ServiceDesc, clustered2)
	grpcSrv3.RegisterService(&databrokerpb.DataBrokerService_ServiceDesc, clustered3)

	start1()
	start2()
	start3()

	client := databrokerpb.NewDataBrokerServiceClient(cc1)

	currentLeader := 0
	failover := func() {
		currentLeader = (currentLeader + 1) % 3
		newCfg1 := cfg1.Clone()
		newCfg1.Options.DataBroker.ClusterLeaderID = null.StringFrom(fmt.Sprintf("databroker-%d", currentLeader+1))
		newCfg2 := cfg2.Clone()
		newCfg2.Options.DataBroker.ClusterLeaderID = null.StringFrom(fmt.Sprintf("databroker-%d", currentLeader+1))
		newCfg3 := cfg3.Clone()
		newCfg3.Options.DataBroker.ClusterLeaderID = null.StringFrom(fmt.Sprintf("databroker-%d", currentLeader+1))
		clustered1.OnConfigChange(t.Context(), newCfg1)
		clustered2.OnConfigChange(t.Context(), newCfg2)
		clustered3.OnConfigChange(t.Context(), newCfg3)
	}
	return client, wrapperGetter{client: client}, failover
}

func waitForRequestCreated(t *testing.T, client databrokerpb.DataBrokerServiceClient, streamID uint64) {
	ctx, ca := context.WithTimeout(t.Context(), 10*time.Second)
	defer ca()
	err := retry.Retry(ctx, "waitForRequestCreated", func(ctx context.Context) error {
		_, err := client.Get(ctx, &databrokerpb.GetRequest{
			Type: "type.googleapis.com/session.StreamAccessRequest",
			Id:   fmt.Sprintf("%x", streamID),
		})
		if err != nil {
			if databrokerpb.IsNotFound(err) {
				return err
			}
			return retry.NewTerminalError(err)
		}
		return nil
	}, retry.WithInitialInterval(1*time.Millisecond), retry.WithMaxInterval(100*time.Millisecond))
	require.NoError(t, err, "timed out waiting for StreamAccessRequest to be created")
}

func waitForRequestDeleted(t *testing.T, client databrokerpb.DataBrokerServiceClient, streamID uint64) {
	ctx, ca := context.WithTimeout(t.Context(), 10*time.Second)
	defer ca()
	err := retry.Retry(ctx, "waitForRequestDeleted", func(ctx context.Context) error {
		record, err := client.Get(ctx, &databrokerpb.GetRequest{
			Type: "type.googleapis.com/session.StreamAccessRequest",
			Id:   fmt.Sprintf("%x", streamID),
		})
		if err != nil {
			if databrokerpb.IsNotFound(err) {
				return nil
			}
			return retry.NewTerminalError(err)
		}
		if record.GetRecord().DeletedAt == nil {
			return errors.New("record is not deleted yet")
		}
		return nil
	}, retry.WithInitialInterval(1*time.Millisecond), retry.WithMaxInterval(100*time.Millisecond))
	require.NoError(t, err, "timed out waiting for StreamAccessRequest to be deleted")
}

func approveRequest(t *testing.T, client databrokerpb.DataBrokerServiceClient, streamID uint64) {
	_, err := client.Patch(t.Context(), &databrokerpb.PatchRequest{
		FieldMask: &fieldmaskpb.FieldMask{
			Paths: []string{"state"},
		},
		Records: []*databrokerpb.Record{
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", streamID),
				Data: marshalAny(&session.StreamAccessRequest{
					State: session.StreamAccessRequest_APPROVED,
				}),
			},
		},
	})
	require.NoError(t, err)
}

func denyRequest(t *testing.T, client databrokerpb.DataBrokerServiceClient, streamID uint64) {
	_, err := client.Patch(t.Context(), &databrokerpb.PatchRequest{
		FieldMask: &fieldmaskpb.FieldMask{
			Paths: []string{"state"},
		},
		Records: []*databrokerpb.Record{
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", streamID),
				Data: marshalAny(&session.StreamAccessRequest{
					State: session.StreamAccessRequest_DENIED,
				}),
			},
		},
	})
	require.NoError(t, err)
}

func newRequestParams(streamID uint64) *session.StreamAccessRequestParams {
	return &session.StreamAccessRequestParams{
		Protocol:  "ssh",
		SessionId: fmt.Sprintf("fake-session-id-%d", streamID),
		UserId:    fmt.Sprintf("fake-user-id-%d", streamID),
		StreamId:  streamID,
		ClusterId: fmt.Sprintf("fake-cluster-id-%d", streamID),
	}
}

func runAccessRequestManager(t *testing.T, mgr *ssh.StreamAccessRequestManager) {
	runAccessRequestManagerCtx(t.Context(), t, mgr)
}

func runAccessRequestManagerCtx(ctx context.Context, t *testing.T, mgr *ssh.StreamAccessRequestManager) {
	go func() {
		done := make(chan struct{})
		defer close(done)
		t.Cleanup(func() { <-done })
		_ = mgr.Run(ctx)
	}()
}

func TestRequestManager(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	t.Run("approve request", func(t *testing.T) {
		replyC := make(chan ssh.AccessRequestReply, 1)
		go func() {
			defer close(replyC)
			streamCtx, streamCa := context.WithCancel(t.Context())
			defer streamCa()
			reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
			assert.NoError(t, err)
			replyC <- reply
		}()

		waitForRequestCreated(t, client, 1)

		approveRequest(t, client, 1)

		select {
		case reply := <-replyC:
			assert.True(t, reply.Approved)
			waitForRequestDeleted(t, client, 1)
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for reply")
		}
	})

	t.Run("deny request", func(t *testing.T) {
		replyC := make(chan ssh.AccessRequestReply, 1)
		go func() {
			defer close(replyC)
			streamCtx, streamCa := context.WithCancel(t.Context())
			defer streamCa()
			reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(2))
			assert.NoError(t, err)
			replyC <- reply
		}()

		waitForRequestCreated(t, client, 2)

		denyRequest(t, client, 2)

		select {
		case reply := <-replyC:
			assert.False(t, reply.Approved)
			waitForRequestDeleted(t, client, 2)
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for reply")
		}
	})
}

func TestRequestManager_MultiInstance(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)
	n := 5

	replies := make([]chan ssh.AccessRequestReply, n)
	for i := range n {
		replies[i] = make(chan ssh.AccessRequestReply, 1)
	}

	for i := range n {
		go func() {
			mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
			runAccessRequestManager(t, mgr)

			streamCtx, streamCa := context.WithCancel(t.Context())
			defer streamCa()

			defer close(replies[i])
			reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(uint64(i)))
			assert.NoError(t, err)
			replies[i] <- reply
		}()
	}

	for i := range n {
		waitForRequestCreated(t, client, uint64(i))
	}

	for i := range n {
		if i%2 == 0 {
			approveRequest(t, client, uint64(i))
		} else {
			denyRequest(t, client, uint64(i))
		}
	}

	for i := range n {
		select {
		case reply := <-replies[i]:
			if i%2 == 0 {
				assert.True(t, reply.Approved)
			} else {
				assert.False(t, reply.Approved)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for reply")
		}
	}

	for i := range n {
		waitForRequestDeleted(t, client, uint64(i))
	}
}

func TestRequestManager_ConcurrentApprovalOrDenial(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)
	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	n := 100 // must be even

	replies := make([]chan ssh.AccessRequestReply, n)
	for i := range n {
		replies[i] = make(chan ssh.AccessRequestReply, 1)
	}

	for i := range n {
		go func() {
			defer close(replies[i])
			streamCtx, streamCa := context.WithCancel(t.Context())
			defer streamCa()
			reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(uint64(i)))
			assert.NoError(t, err)
			replies[i] <- reply
		}()
	}

	for i := range n {
		waitForRequestCreated(t, client, uint64(i))
	}

	for i := range n {
		a, b := session.StreamAccessRequest_APPROVED, session.StreamAccessRequest_DENIED
		if i%2 == 0 {
			a, b = b, a
		}
		patches := []*databrokerpb.Record{
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", i),
				Data: marshalAny(&session.StreamAccessRequest{
					State: a,
				}),
			},
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", i),
				Data: marshalAny(&session.StreamAccessRequest{
					State: b,
				}),
			},
		}
		_, err := client.Patch(t.Context(), &databrokerpb.PatchRequest{
			FieldMask: &fieldmaskpb.FieldMask{
				Paths: []string{"state"},
			},
			Records: patches,
		})
		assert.NoError(t, err)
	}

	var numApprovals, numDenials int
	for i := range n {
		select {
		case reply := <-replies[i]:
			if reply.Approved {
				numApprovals++
			} else {
				numDenials++
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for reply")
		}
	}

	for i := range n {
		waitForRequestDeleted(t, client, uint64(i))
	}

	assert.Equal(t, numApprovals, n/2)
	assert.Equal(t, numDenials, n/2)
}

func TestRequestManager_ShutdownCancel(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	ctx, ca := context.WithCancel(t.Context())

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManagerCtx(ctx, t, mgr)

	errC := make(chan error, 1)
	go func() {
		defer close(errC)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		_, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
		errC <- err
	}()

	waitForRequestCreated(t, client, 1)
	time.Sleep(100 * time.Millisecond) // give the syncer time to receive the new request
	ca()

	select {
	case err := <-errC:
		assert.ErrorContains(t, err, "server shutting down")
		waitForRequestDeleted(t, client, 1)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

func TestRequestManager_RecordExpires(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	errC := make(chan error, 1)
	go func() {
		defer close(errC)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		_, err := mgr.DoRequest(streamCtx, 200*time.Millisecond, newRequestParams(1))
		require.Error(t, err)
		errC <- err
	}()

	waitForRequestCreated(t, client, 1)

	select {
	case err := <-errC:
		assert.ErrorContains(t, err, "access request expired")
		waitForRequestDeleted(t, client, 1)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for request to expire")
	}
}

func TestRequestManager_StaleRecords(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	_, err := client.Put(t.Context(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", 1234),
				Data: marshalAny(&session.StreamAccessRequest{
					Params:    newRequestParams(1234),
					CreatedAt: timestamppb.New(time.Now().Add(-2 * time.Minute)),
					ExpiresAt: timestamppb.New(time.Now().Add(-1 * time.Minute)),
					State:     session.StreamAccessRequest_PENDING,
				}),
			},
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", 2345),
				Data: marshalAny(&session.StreamAccessRequest{
					Params:    newRequestParams(2345),
					CreatedAt: timestamppb.New(time.Now().Add(-2 * time.Minute)),
					ExpiresAt: timestamppb.New(time.Now().Add(-1 * time.Minute)),
					State:     session.StreamAccessRequest_APPROVED,
				}),
			},
		},
	})
	require.NoError(t, err)

	waitForRequestCreated(t, client, 1234)
	waitForRequestCreated(t, client, 2345)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	waitForRequestDeleted(t, client, 1234)
	waitForRequestDeleted(t, client, 2345)
	_ = mgr
}

func TestRequestManager_RequestRecordsDeleted(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	replyC := make(chan ssh.AccessRequestReply, 1)
	go func() {
		defer close(replyC)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
		assert.NoError(t, err)
		replyC <- reply
	}()

	waitForRequestCreated(t, client, 1)

	_, err := storage.DeleteDataBrokerRecord(
		t.Context(),
		client,
		"type.googleapis.com/session.StreamAccessRequest",
		"1",
	)
	require.NoError(t, err)

	select {
	case reply := <-replyC:
		assert.False(t, reply.Approved)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

func TestRequestManager_StreamCanceled(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	streamCtx, streamCa := context.WithCancel(t.Context())

	errC := make(chan error, 1)
	go func() {
		defer close(errC)
		_, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
		errC <- err
	}()

	waitForRequestCreated(t, client, 1)

	streamCa()

	select {
	case err := <-errC:
		assert.ErrorIs(t, err, status.Error(codes.Canceled, "context canceled"))
		waitForRequestDeleted(t, client, 1)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

func TestRequestManager_DatabrokerClear(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	replyC1 := make(chan ssh.AccessRequestReply, 1)
	go func() {
		defer close(replyC1)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
		assert.NoError(t, err)
		replyC1 <- reply
	}()

	replyC2 := make(chan ssh.AccessRequestReply, 1)
	go func() {
		defer close(replyC2)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(2))
		assert.NoError(t, err)
		replyC2 <- reply
	}()

	waitForRequestCreated(t, client, 1)
	waitForRequestCreated(t, client, 2)

	_, err := client.Clear(t.Context(), &emptypb.Empty{})
	require.NoError(t, err)

	select {
	case reply := <-replyC1:
		assert.False(t, reply.Approved)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}

	select {
	case reply := <-replyC2:
		assert.False(t, reply.Approved)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

func TestRequestManager_IgnoreInvalidRecords(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	_, err := client.Put(t.Context(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", 1),
				Data: nil,
			},
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", 2),
				Data: marshalAny(&session.StreamAccessRequest{
					Params:    newRequestParams(2),
					CreatedAt: timestamppb.New(time.Now()),
					ExpiresAt: timestamppb.New(time.Now().Add(1 * time.Minute)),
					State:     session.StreamAccessRequest_APPROVED,
				}),
			},
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", 3),
				Data: marshalAny(&session.StreamAccessRequest{
					Params:    newRequestParams(3),
					CreatedAt: timestamppb.New(time.Now()),
					ExpiresAt: timestamppb.New(time.Now().Add(1 * time.Minute)),
					State:     session.StreamAccessRequest_DENIED,
				}),
			},
		},
	})
	require.NoError(t, err)

	waitForRequestCreated(t, client, 1)
	waitForRequestCreated(t, client, 2)
	waitForRequestCreated(t, client, 3)

	replyC := make(chan ssh.AccessRequestReply, 1)
	go func() {
		defer close(replyC)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(4))
		assert.NoError(t, err)
		replyC <- reply
	}()

	waitForRequestCreated(t, client, 4)

	approveRequest(t, client, 4)

	select {
	case reply := <-replyC:
		assert.True(t, reply.Approved)
		waitForRequestDeleted(t, client, 4)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

type srvDatabrokerPutError struct {
	databrokerpb.DataBrokerServiceServer
}

func (m *srvDatabrokerPutError) SyncLatest(_ *databrokerpb.SyncLatestRequest, stream databrokerpb.DataBrokerService_SyncLatestServer) error {
	stream.Send(&databrokerpb.SyncLatestResponse{
		Response: &databrokerpb.SyncLatestResponse_Versions{Versions: &databrokerpb.Versions{}},
	})
	return nil
}

func (m *srvDatabrokerPutError) Sync(_ *databrokerpb.SyncRequest, stream databrokerpb.DataBrokerService_SyncServer) error {
	<-stream.Context().Done()
	return nil
}

func (m *srvDatabrokerPutError) Put(context.Context, *databrokerpb.PutRequest) (*databrokerpb.PutResponse, error) {
	return nil, status.Errorf(codes.Internal, "test error")
}

var _ databrokerpb.DataBrokerServiceServer = (*srvDatabrokerPutError)(nil)

func TestRequestManager_DatabrokerPutError(t *testing.T) {
	t.Parallel()

	_, clientGetter := initDatabrokerServer(t, &srvDatabrokerPutError{})
	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	errC := make(chan error, 1)
	go func() {
		defer close(errC)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		_, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
		errC <- err
	}()

	select {
	case err := <-errC:
		assert.ErrorContains(t, err, "error creating access request")
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

type srvDatabrokerInitialSyncError struct {
	databrokerpb.DataBrokerServiceServer
}

func (m *srvDatabrokerInitialSyncError) SyncLatest(_ *databrokerpb.SyncLatestRequest, _ databrokerpb.DataBrokerService_SyncLatestServer) error {
	return status.Errorf(codes.Internal, "test error")
}

var _ databrokerpb.DataBrokerServiceServer = (*srvDatabrokerInitialSyncError)(nil)

func TestRequestManager_DatabrokerInitialSyncError(t *testing.T) {
	t.Parallel()
	_, clientGetter := initDatabrokerServer(t, &srvDatabrokerInitialSyncError{})
	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)
	_, err := mgr.DoRequest(t.Context(), 100*time.Millisecond, newRequestParams(1))
	assert.ErrorIs(t, err, status.Errorf(codes.Unavailable, "timed out waiting for databroker sync"))
}

type srvDatabrokerDeleteError struct {
	databrokerpb.DataBrokerServiceServer
}

func (m *srvDatabrokerDeleteError) Put(ctx context.Context, req *databrokerpb.PutRequest) (*databrokerpb.PutResponse, error) {
	if req.Records[0].DeletedAt != nil {
		return nil, status.Errorf(codes.Internal, "test error")
	}
	return m.DataBrokerServiceServer.Put(ctx, req)
}

var _ databrokerpb.DataBrokerServiceServer = (*srvDatabrokerDeleteError)(nil)

func TestRequestManager_DatabrokerDeleteError(t *testing.T) {
	t.Parallel()
	client, clientGetter := initDatabrokerServer(t, &srvDatabrokerDeleteError{
		DataBrokerServiceServer: databroker.NewBackendServer(telemetry.NewNoopProvider()),
	})
	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)
	replyC := make(chan ssh.AccessRequestReply, 1)
	go func() {
		defer close(replyC)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
		assert.NoError(t, err)
		replyC <- reply
	}()

	waitForRequestCreated(t, client, 1)

	approveRequest(t, client, 1)

	select {
	case reply := <-replyC:
		assert.True(t, reply.Approved)
		time.Sleep(100 * time.Millisecond)
		waitForRequestCreated(t, client, 1) // the request should not be deleted
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

type srvShutdownBeforeNewRecordSynced struct {
	onRecordCreated func()
	databrokerpb.DataBrokerServiceServer
}

func (m *srvShutdownBeforeNewRecordSynced) Put(ctx context.Context, req *databrokerpb.PutRequest) (*databrokerpb.PutResponse, error) {
	m.onRecordCreated()
	return m.DataBrokerServiceServer.Put(ctx, req)
}

var _ databrokerpb.DataBrokerServiceServer = (*srvShutdownBeforeNewRecordSynced)(nil)

func TestRequestManager_ShutdownBeforeNewRecordSynced(t *testing.T) {
	t.Parallel()

	ctx, ca := context.WithCancel(t.Context())

	_, clientGetter := initDatabrokerServer(t, &srvShutdownBeforeNewRecordSynced{
		DataBrokerServiceServer: databroker.NewBackendServer(telemetry.NewNoopProvider()),
		onRecordCreated:         ca,
	})
	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManagerCtx(ctx, t, mgr)

	errC := make(chan error, 1)
	go func() {
		defer close(errC)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		_, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
		errC <- err
	}()

	select {
	case err := <-errC:
		assert.ErrorContains(t, err, "server shutting down")
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

type srvStreamShutdownBeforeNewRecordSynced struct {
	onRecordDropped func()
	databrokerpb.DataBrokerServiceServer
}

type streamWrapper struct {
	grpc.ServerStreamingServer[databrokerpb.SyncResponse]
	onRecordDropped func()
}

func (sw *streamWrapper) Send(resp *databrokerpb.SyncResponse) error {
	if resp.GetRecord().GetType() == "type.googleapis.com/session.StreamAccessRequest" &&
		resp.GetRecord().GetId() == "1" {
		sw.onRecordDropped()
		return nil
	}
	return sw.ServerStreamingServer.Send(resp)
}

func (m *srvStreamShutdownBeforeNewRecordSynced) Sync(req *databrokerpb.SyncRequest, stream grpc.ServerStreamingServer[databrokerpb.SyncResponse]) error {
	return m.DataBrokerServiceServer.Sync(req, &streamWrapper{
		ServerStreamingServer: stream,
		onRecordDropped:       m.onRecordDropped,
	})
}

var _ databrokerpb.DataBrokerServiceServer = (*srvStreamShutdownBeforeNewRecordSynced)(nil)

func TestRequestManager_StreamShutdownBeforeNewRecordSynced(t *testing.T) {
	t.Parallel()

	streamCtx, streamCa := context.WithCancel(t.Context())

	_, clientGetter := initDatabrokerServer(t, &srvStreamShutdownBeforeNewRecordSynced{
		DataBrokerServiceServer: databroker.NewBackendServer(telemetry.NewNoopProvider()),
		onRecordDropped: func() {
			go func() {
				time.Sleep(100 * time.Millisecond) // allow the Put request to succeed
				streamCa()
			}()
		},
	})
	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	errC := make(chan error, 1)
	go func() {
		defer close(errC)
		_, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
		errC <- err
	}()

	select {
	case err := <-errC:
		assert.ErrorIs(t, err, status.Error(codes.Canceled, "context canceled"))
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

func TestRequestManager_RequestApprovedAfterExpiry(t *testing.T) {
	// This situation is not likely to happen in practice except by approving
	// the request exactly as it expires, then getting unlucky timing. In that
	// case it is not an issue if the request is accepted; the check mainly
	// exists to guard against possible future bugs. It can be tested easily by
	// modifying the ExpiresAt field of the request to be earlier than the actual
	// expiration.

	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	replyC := make(chan ssh.AccessRequestReply, 1)
	go func() {
		defer close(replyC)
		streamCtx, streamCa := context.WithCancel(t.Context())
		defer streamCa()
		reply, err := mgr.DoRequest(streamCtx, 10*time.Second, newRequestParams(1))
		assert.NoError(t, err)
		replyC <- reply
	}()

	waitForRequestCreated(t, client, 1)

	_, err := client.Patch(t.Context(), &databrokerpb.PatchRequest{
		FieldMask: &fieldmaskpb.FieldMask{
			Paths: []string{"state", "expires_at"},
		},
		Records: []*databrokerpb.Record{
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   fmt.Sprintf("%x", uint64(1)),
				Data: marshalAny(&session.StreamAccessRequest{
					State:     session.StreamAccessRequest_APPROVED,
					ExpiresAt: timestamppb.New(time.Now().Add(-1 * time.Microsecond)),
				}),
			},
		},
	})
	require.NoError(t, err)

	select {
	case reply := <-replyC:
		assert.False(t, reply.Approved)
		waitForRequestDeleted(t, client, 1)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for reply")
	}
}

func TestRequestManager_ShutDown(t *testing.T) {
	t.Parallel()
	srv := &srvDatabrokerInitialSyncError{}
	cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		s.RegisterService(&databrokerpb.DataBrokerService_ServiceDesc, srv)
	})

	doneC := make(chan chan struct{}, 1)
	ctx, ca := context.WithCancel(t.Context())
	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), wrapperGetter{client: databrokerpb.NewDataBrokerServiceClient(cc)})
	go func() {
		done := make(chan struct{})
		defer close(done)
		doneC <- done
		mgr.Run(ctx)
	}()

	done := <-doneC
	ca()
	<-done

	_, err := mgr.DoRequest(t.Context(), 10*time.Second, newRequestParams(1))
	assert.ErrorIs(t, err, status.Errorf(codes.Unavailable, "server stopped"))
}

func TestRequestManager_DuplicateRecords(t *testing.T) {
	t.Parallel()

	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	// There should never be duplicate requests for the same stream ID. Or at
	// least, it would be rather unlikely.
	go mgr.DoRequest(t.Context(), 10*time.Second, newRequestParams(1))
	waitForRequestCreated(t, client, 1)
	_, err := mgr.DoRequest(t.Context(), 10*time.Second, newRequestParams(1))
	assert.ErrorContains(t, err, "duplicate access request for stream 1")
}

func TestClusteredDatabrokerFailover(t *testing.T) {
	client, clientGetter, failover := initClusteredDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	// Run this a few times to make sure it can maintain consistent state and that
	// no records are leaked in the cache
	nextStreamID := uint64(1)
	newStreamID := func() (next uint64) {
		next = nextStreamID
		nextStreamID++
		return
	}
	for i := 0; i < 3 && !t.Failed(); i++ {
		var waitDuration time.Duration
		var gotApprovedReq, gotDeniedReq bool
		iteration := 1

		for (!gotApprovedReq || !gotDeniedReq) && !t.Failed() {
			t.Logf("iteration %d", iteration)

			replyC := make(chan ssh.AccessRequestReply, 1)

			info, err := client.ServerInfo(t.Context(), &emptypb.Empty{})
			require.NoError(t, err)

			serverVersion := info.ServerVersion

			streamID := newStreamID()
			go func() {
				defer close(replyC)
				streamCtx, streamCa := context.WithCancel(t.Context())
				defer streamCa()
				reply, err := mgr.DoRequest(streamCtx, 20*time.Second, newRequestParams(streamID))
				assert.NoError(t, err)
				replyC <- reply
			}()

			waitForRequestCreated(t, client, streamID)

			if gotDeniedReq {
				// to make it more likely to get an approved request, sleep for
				// increasing durations to allow the followers to sync
				waitDuration = min(4*time.Second, waitDuration+500*time.Millisecond)
				time.Sleep(waitDuration)
			}
			failover()

			updated := false
			for range 50 {
				info, err := client.ServerInfo(t.Context(), &emptypb.Empty{})
				if err != nil || info.ServerVersion == serverVersion {
					time.Sleep(100 * time.Millisecond)
					continue
				}
				updated = true
			}
			require.True(t, updated, "timed out waiting for server version to update")

			approveRequest(t, client, streamID)

			select {
			case reply := <-replyC:
				if reply.Approved {
					gotApprovedReq = true
					t.Logf("iteration %d: got approved request (wait duration: %s)", iteration, waitDuration)
				} else {
					gotDeniedReq = true
					t.Logf("iteration %d: got denied request", iteration)
				}
				<-replyC
				waitForRequestDeleted(t, client, streamID)
				iteration++
			case <-time.After(10 * time.Second):
				t.Fatalf("iteration %d: timed out waiting for reply", iteration)
			}
		}

		// wait for the request to be deleted from the cache (this should happen
		// quickly, but it is not always immediate)
		if !assert.Eventually(t, func() bool { return mgr.RequestCacheSizeForTest() == 0 }, 1*time.Second, 25*time.Millisecond) {
			t.Errorf("note: stale request keys: %v", mgr.RequestKeysForTest())
		}
	}
}

func TestDeleteAllRecords(t *testing.T) {
	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	replyC := make(chan ssh.AccessRequestReply, 3)
	for i := range 3 {
		go func() {
			reply, err := mgr.DoRequest(t.Context(), 10*time.Second, newRequestParams(uint64(i)))
			assert.NoError(t, err)
			replyC <- reply
		}()
	}

	waitForRequestCreated(t, client, 0)
	waitForRequestCreated(t, client, 1)
	waitForRequestCreated(t, client, 2)

	// The records exist in the databroker, but the manager may not have synced all
	// of them yet, and it can only cancel requests it has seen. Keep deleting until
	// every request is canceled.
	timeout := time.After(5 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	mgr.DeleteAllRecords(t.Context())
	for received := 0; received < 3; {
		select {
		case reply := <-replyC:
			assert.False(t, reply.Approved)
			received++
		case <-ticker.C:
			mgr.DeleteAllRecords(t.Context())
		case <-timeout:
			t.Fatalf("timed out waiting for requests to be canceled: got %d of 3", received)
		}
	}
}

func TestRecentlySeenRequestIDs(t *testing.T) {
	t.Parallel()
	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	approved := make(chan bool, 1)
	go func() {
		reply, err := mgr.DoRequest(t.Context(), 10*time.Second, newRequestParams(1))
		assert.NoError(t, err)
		approved <- reply.Approved
	}()
	waitForRequestCreated(t, client, 1)
	denyRequest(t, client, 1)
	require.False(t, <-approved)
	waitForRequestDeleted(t, client, 1)

	_, err := mgr.DoRequest(t.Context(), 10*time.Second, newRequestParams(1))
	assert.ErrorContains(t, err, "duplicate access request for stream 1")

	// New Pending record updates for recently seen stream ids should be ignored,
	// and if such a request is then approved/denied, the request should be
	// canceled instead. This can happen if data loss occurs and older versions
	// of a record are synced.

	waitForRequestDeleted(t, client, 1)

	_, err = client.Put(context.Background(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{
			{
				Type: protoutil.GetTypeURLFor[session.StreamAccessRequest](),
				Id:   "1",
				Data: marshalAny(&session.StreamAccessRequest{
					Params:    newRequestParams(1),
					CreatedAt: timestamppb.Now(),
					ExpiresAt: timestamppb.New(time.Now().Add(1 * time.Minute)),
					State:     session.StreamAccessRequest_PENDING,
				}),
			},
		},
	})
	assert.NoError(t, err)

	waitForRequestCreated(t, client, 1)
	approveRequest(t, client, 1)
	for range 5 {
		assert.Equal(t, 0, mgr.RequestCacheSizeForTest())
		time.Sleep(10 * time.Millisecond)
	}

	_, err = client.Put(context.Background(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{
			{
				Type:      protoutil.GetTypeURLFor[session.StreamAccessRequest](),
				Id:        "1",
				DeletedAt: timestamppb.Now(),
			},
		},
	})
	assert.NoError(t, err)
	waitForRequestDeleted(t, client, 1)
	for range 5 {
		assert.Equal(t, 0, mgr.RequestCacheSizeForTest())
		time.Sleep(10 * time.Millisecond)
	}

	_, err = client.Put(context.Background(), &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{
			{
				Type: protoutil.GetTypeURLFor[session.StreamAccessRequest](),
				Id:   "1",
				Data: marshalAny(&session.StreamAccessRequest{
					Params:    newRequestParams(1),
					CreatedAt: timestamppb.Now(),
					ExpiresAt: timestamppb.New(time.Now().Add(1 * time.Minute)),
					State:     session.StreamAccessRequest_APPROVED,
				}),
			},
		},
	})
	assert.NoError(t, err)

	waitForRequestCreated(t, client, 1)
	for range 5 {
		assert.Equal(t, 0, mgr.RequestCacheSizeForTest())
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCanceledRequests(t *testing.T) {
	client, clientGetter := initDatabrokerServer(t)

	mgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), clientGetter)
	runAccessRequestManager(t, mgr)

	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			ctx, ca := context.WithCancel(t.Context())
			go func() {
				time.Sleep(time.Duration(rand.IntN(10)) * time.Millisecond)
				ca()
			}()
			_, err := mgr.DoRequest(ctx, 10*time.Second, newRequestParams(uint64(i)))
			assert.Error(t, err)
		})
	}
	wg.Wait()
	if !assert.Eventually(t, func() bool {
		return mgr.RequestCacheSizeForTest() == 0
	}, 10*time.Second, 100*time.Millisecond) {
		runtime.Breakpoint()
	}

	assert.Eventually(t, func() bool {
		remaining := []string{}
		stream, err := client.SyncLatest(t.Context(), &databrokerpb.SyncLatestRequest{
			Type: protoutil.GetTypeURLFor[session.StreamAccessRequest](),
		})
		if err != nil {
			return false
		}
		for {
			res, err := stream.Recv()
			switch {
			case errors.Is(err, io.EOF):
				if len(remaining) > 0 {
					t.Logf("remaining records not deleted: %v", remaining)
				}
				return len(remaining) == 0
			case err != nil:
				return false
			}

			switch res := res.GetResponse().(type) {
			case *databrokerpb.SyncLatestResponse_Versions:
			case *databrokerpb.SyncLatestResponse_Record:
				if res.Record.DeletedAt == nil {
					remaining = append(remaining, res.Record.Id)
				}
			}
		}
	}, 10*time.Second, 1*time.Second)
}
