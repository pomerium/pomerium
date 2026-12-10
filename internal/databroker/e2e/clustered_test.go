package e2e

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/databroker"
	"github.com/pomerium/pomerium/internal/databroker/raft"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/pkg/grpc"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/netutil"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

// TestClusteredDataBroker runs a three node raft-backed databroker cluster,
// each node being a full pomerium instance, and verifies leader election,
// replication to followers, and failover when the leader is stopped.
func TestClusteredDataBroker(t *testing.T) {
	const numNodes = 3

	// speed up leader election, failover and replication
	raft.DebugUseFasterTimeouts.Store(true)
	t.Cleanup(func() { raft.DebugUseFasterTimeouts.Store(false) })
	databroker.DebugUseFasterFollowerBatching.Store(true)
	t.Cleanup(func() { databroker.DebugUseFasterFollowerBatching.Store(false) })

	raftPorts, err := netutil.AllocatePorts(numNodes)
	require.NoError(t, err)

	type node struct {
		id         string
		env        testenv.Environment
		client     databrokerpb.DataBrokerServiceClient
		checkpoint databrokerpb.CheckpointServiceClient
	}
	nodes := make([]*node, numNodes)
	for i := range nodes {
		nodes[i] = &node{
			id: fmt.Sprintf("node-%d", i+1),
			// span reference tracking doesn't work with multiple environments
			// in the same process, since spans cross between them
			env: testenv.New(t, testenv.WithTraceDebugFlags(0)),
		}
	}

	// all nodes must share the same key: it's used for both the raft
	// transport and the gRPC calls between nodes
	sharedSecret := nodes[0].env.SharedSecret()

	for i, n := range nodes {
		n.env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
			cfg.Options.SharedKey = base64.StdEncoding.EncodeToString(sharedSecret)

			// the other nodes' ports are resolved when they start, which
			// happens before this modifier is invoked
			var clusterNodes config.DataBrokerClusterNodes
			for j, other := range nodes {
				clusterNodes = append(clusterNodes, config.DataBrokerClusterNode{
					ID:          other.id,
					GRPCAddress: fmt.Sprintf("http://%s:%d", other.env.Host(), other.env.Ports().GRPC.Value()),
					RaftAddress: null.StringFrom(net.JoinHostPort(other.env.Host(), raftPorts[j])),
				})
			}
			cfg.Options.DataBroker.ClusterNodeID = null.StringFrom(n.id)
			cfg.Options.DataBroker.ClusterNodes = clusterNodes
			cfg.Options.DataBroker.RaftBindAddress = null.StringFrom(net.JoinHostPort(n.env.Host(), raftPorts[i]))
		}))
	}

	for _, n := range nodes {
		n.env.Start()
	}
	// readiness is determined by waiting for a leader below: the log based
	// snippets.WaitStartupComplete doesn't work with multiple environments
	for _, n := range nodes {
		// connect directly to the control plane gRPC port, bypassing envoy
		cc, err := grpc.NewGRPCClientConn(t.Context(), &grpc.Options{
			Address:      fmt.Sprintf("%s:%d", n.env.Host(), n.env.Ports().GRPC.Value()),
			SignedJWTKey: sharedSecret,
		}, googlegrpc.WithConnectParams(googlegrpc.ConnectParams{
			// the node may not be listening yet, so retry quickly instead
			// of using the default 1s backoff
			Backoff:           backoff.Config{BaseDelay: 50 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: time.Second},
			MinConnectTimeout: time.Second,
		}))
		require.NoError(t, err)
		t.Cleanup(func() { _ = cc.Close() })
		n.client = databrokerpb.NewDataBrokerServiceClient(cc)
		n.checkpoint = databrokerpb.NewCheckpointServiceClient(cc)
	}

	// callCtx returns a context with a short timeout, so calls to stopped
	// nodes fail instead of waiting for the connection to become ready
	callCtx := func(mode databrokerpb.ClusterRequestMode) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		return databrokerpb.WithOutgoingClusterRequestMode(ctx, mode), cancel
	}

	// waitForLeader waits until exactly one of the given nodes reports
	// itself as the leader, and all the others report as followers
	waitForLeader := func(candidates []*node) (leader *node, followers []*node) {
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			leader, followers = nil, nil
			for _, n := range candidates {
				ctx, cancel := callCtx(databrokerpb.ClusterRequestModeLocal)
				res, err := n.checkpoint.GetCheckpoint(ctx, new(databrokerpb.GetCheckpointRequest))
				cancel()
				if !assert.NoError(c, err, "%s: get checkpoint", n.id) {
					return
				}
				if res.GetIsLeader() {
					leader = n
				} else {
					followers = append(followers, n)
				}
			}
			assert.NotNil(c, leader, "no leader elected")
			assert.Len(c, followers, len(candidates)-1, "expected a single leader")
		}, time.Minute, 50*time.Millisecond)
		return leader, followers
	}

	// put writes a record through the given node
	put := func(via *node, id, value string) {
		ctx, cancel := callCtx(databrokerpb.ClusterRequestModeDefault)
		defer cancel()
		_, err := via.client.Put(ctx, &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{{
				Type: "example",
				Id:   id,
				Data: protoutil.NewAnyString(value),
			}},
		})
		require.NoError(t, err, "%s: put %s", via.id, id)
	}

	// waitForLocalRecord waits for a record to be in a node's local store
	waitForLocalRecord := func(n *node, id, value string) {
		expected := protoutil.NewAnyString(value)
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			ctx, cancel := callCtx(databrokerpb.ClusterRequestModeLocal)
			defer cancel()
			res, err := n.client.Get(ctx, &databrokerpb.GetRequest{Type: "example", Id: id})
			if !assert.NoError(c, err, "%s: get %s", n.id, id) {
				return
			}
			assert.True(c, proto.Equal(expected, res.GetRecord().GetData()),
				"%s: unexpected data for %s: %v", n.id, id, res.GetRecord().GetData())
		}, 30*time.Second, 50*time.Millisecond)
	}

	leader, followers := waitForLeader(nodes)
	t.Logf("initial leader: %s", leader.id)

	// writes to the leader replicate to all followers
	put(leader, "record-1", "written-to-leader")
	for _, n := range nodes {
		waitForLocalRecord(n, "record-1", "written-to-leader")
	}

	// writes to a follower are forwarded to the leader and replicated
	put(followers[0], "record-2", "written-to-follower")
	for _, n := range nodes {
		waitForLocalRecord(n, "record-2", "written-to-follower")
	}

	// followers refuse requests that must be handled by the leader
	for _, n := range followers {
		ctx, cancel := callCtx(databrokerpb.ClusterRequestModeLeader)
		_, err := n.client.Get(ctx, &databrokerpb.GetRequest{Type: "example", Id: "record-1"})
		cancel()
		assert.ErrorIs(t, err, databrokerpb.ErrNodeIsNotLeader, "%s: leader-mode request", n.id)
	}

	// stop the leader, the remaining two nodes still have quorum and should
	// elect a new leader
	t.Logf("stopping leader: %s", leader.id)
	leader.env.Stop()

	newLeader, newFollowers := waitForLeader(followers)
	t.Logf("new leader: %s", newLeader.id)
	require.NotEqual(t, leader.id, newLeader.id)

	// records written before the failover are still available
	for _, n := range followers {
		waitForLocalRecord(n, "record-1", "written-to-leader")
		waitForLocalRecord(n, "record-2", "written-to-follower")
	}

	// writes after failover replicate to the remaining nodes
	put(newFollowers[0], "record-3", "written-after-failover")
	for _, n := range followers {
		waitForLocalRecord(n, "record-3", "written-after-failover")
	}
}
