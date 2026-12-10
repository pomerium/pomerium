package raft

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/hashicorp/raft"

	"github.com/pomerium/pomerium/config"
)

var ErrNoClusterID = errors.New("no cluster id defined")

// DebugUseFasterTimeouts shortens raft timeouts so leader election and
// failover happen faster. It is only intended for tests.
var DebugUseFasterTimeouts atomic.Bool

// A Node is a raft node.
type Node interface {
	DeregisterObserver(*raft.Observer)
	LeaderWithID() (raft.ServerAddress, raft.ServerID)
	RegisterObserver(*raft.Observer)
	Shutdown() raft.Future
}

// NewNode creates a new raft Node.
func NewNode(streamLayer StreamLayer, options config.DataBrokerOptions) (Node, error) {
	if !options.ClusterNodeID.IsValid() {
		return nil, ErrNoClusterID
	}
	nodeID := options.ClusterNodeID.String

	conf := raft.DefaultConfig()
	conf.LocalID = raft.ServerID(nodeID)
	conf.Logger = newLogger("raft-node")
	if DebugUseFasterTimeouts.Load() {
		conf.HeartbeatTimeout = 200 * time.Millisecond
		conf.ElectionTimeout = 200 * time.Millisecond
		conf.LeaderLeaseTimeout = 100 * time.Millisecond
	}

	fsm := NewFSM()
	logs := NewLogStore()
	stable := NewStableStore()
	snaps := NewSnapshotStore()
	trans := NewTransport(streamLayer)

	r, err := raft.NewRaft(conf, fsm, logs, stable, snaps, trans)
	if err != nil {
		return nil, fmt.Errorf("error creating raft node: %w", err)
	}

	var configuration raft.Configuration
	for _, n := range options.ClusterNodes {
		configuration.Servers = append(configuration.Servers, raft.Server{
			Suffrage: raft.Voter,
			ID:       raft.ServerID(n.ID),
			Address:  raft.ServerAddress(n.RaftAddress.String),
		})
	}
	err = r.BootstrapCluster(configuration).Error()
	if err != nil {
		_ = r.Shutdown().Error()
		return nil, fmt.Errorf("error bootstrapping cluster: %w", err)
	}

	return addGlobalRaftNode(r), nil
}
