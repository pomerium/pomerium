package raft_test

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"

	"github.com/pomerium/pomerium/config"
	databroker_raft "github.com/pomerium/pomerium/internal/databroker/raft"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/netutil"
)

func TestStreamLayer(t *testing.T) {
	t.Parallel()

	ports, err := netutil.AllocatePorts(3)
	require.NoError(t, err)

	addrs := make([]raft.ServerAddress, len(ports))
	for i, p := range ports {
		addrs[i] = raft.ServerAddress(net.JoinHostPort("127.0.0.1", p))
	}

	t.Run("uninitialized", func(t *testing.T) {
		l := databroker_raft.NewStreamLayer(telemetry.NewNoopProvider())
		_, err := l.Accept()
		assert.ErrorIs(t, err, databroker_raft.ErrListenerNotAvailable)
		_, err = l.Dial(addrs[0], time.Second)
		assert.ErrorIs(t, err, databroker_raft.ErrDialerNotAvailable)
	})

	cfg := config.New(&config.Options{
		SharedKey: cryptutil.NewBase64Key(),
	})

	cfg1 := cfg.Clone()
	cfg1.Options.DataBroker.RaftBindAddress = null.StringFrom(string(addrs[1]))
	l1 := databroker_raft.NewStreamLayer(telemetry.NewNoopProvider())
	l1.OnConfigChange(t.Context(), cfg1)

	cfg2 := cfg.Clone()
	cfg2.Options.DataBroker.RaftBindAddress = null.StringFrom(string(addrs[2]))
	l2 := databroker_raft.NewStreamLayer(telemetry.NewNoopProvider())
	l2.OnConfigChange(t.Context(), cfg2)

	var wg sync.WaitGroup

	wg.Go(func() {
		conn, err := l2.Dial(addrs[1], 10*time.Second)
		require.NoError(t, err)

		buf := make([]byte, 1)

		n, err := conn.Write(buf)
		assert.NoError(t, err)
		assert.Equal(t, 1, n)

		n, err = conn.Read(buf)
		assert.NoError(t, err)
		assert.Equal(t, 1, n)

		assert.NoError(t, conn.Close())
	})

	wg.Go(func() {
		conn, err := l1.Accept()
		require.NoError(t, err)

		buf := make([]byte, 1)
		n, err := conn.Read(buf)
		assert.NoError(t, err)
		assert.Equal(t, 1, n)

		n, err = conn.Write(buf)
		assert.NoError(t, err)
		assert.Equal(t, 1, n)

		assert.NoError(t, conn.Close())
	})

	wg.Wait()
}
