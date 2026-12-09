package isc

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDialListen(t *testing.T) {
	t.Parallel()

	mgr := NewManager(WithPreSharedKey([]byte("psk-1")))
	li, err := mgr.Listen(t.Context(), "databroker", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = li.Close() })

	conn, err := mgr.Dial(t.Context(), "console", "databroker", li.Addr().String())
	require.NoError(t, err)

	// addr := whoamiServer(t, mgr, "databroker")

	// t.Run("ok", func(t *testing.T) {
	// 	t.Parallel()

	// 	conn, err := mgr.Dial(t.Context(), "authorize", "databroker", addr)
	// 	require.NoError(t, err)
	// 	defer conn.Close()

	// 	caller, err := readWhoami(conn)
	// 	require.NoError(t, err)
	// 	assert.Equal(t, "authorize", caller, "server should see the calling service")

	// 	callee, err := PeerService(conn)
	// 	require.NoError(t, err)
	// 	assert.Equal(t, "databroker", callee, "client should see the called service")

	// 	state := conn.(*tls.Conn).ConnectionState()
	// 	assert.Equal(t, uint16(tls.VersionTLS13), state.Version)
	// })

	// t.Run("caller identity", func(t *testing.T) {
	// 	t.Parallel()

	// 	for _, from := range []string{"authenticate", "proxy", "databroker"} {
	// 		caller, err := whoami(t.Context(), mgr, from, "databroker", addr)
	// 		require.NoError(t, err)
	// 		assert.Equal(t, from, caller)
	// 	}
	// })

	// t.Run("different pre-shared key", func(t *testing.T) {
	// 	t.Parallel()

	// 	other := NewManager(WithPreSharedKey([]byte("psk-2")))
	// 	_, err := whoami(t.Context(), other, "authorize", "databroker", addr)
	// 	assert.Error(t, err)
	// })

	// t.Run("wrong service", func(t *testing.T) {
	// 	t.Parallel()

	// 	// The server presents the databroker certificate, so a client expecting
	// 	// proxy rejects it.
	// 	_, err := whoami(t.Context(), mgr, "authorize", "proxy", addr)
	// 	assert.Error(t, err)
	// })

	// t.Run("no client certificate", func(t *testing.T) {
	// 	t.Parallel()

	// 	cfg, err := mgr.clientTLSConfig("authorize", "databroker")
	// 	require.NoError(t, err)
	// 	cfg.Certificates = nil

	// 	conn, err := tls.Dial("tcp", addr, cfg)
	// 	if err == nil {
	// 		// In TLS 1.3 the server's rejection of the client certificate
	// 		// arrives after the client's handshake completes.
	// 		_, err = readWhoami(conn)
	// 		conn.Close()
	// 	}
	// 	assert.Error(t, err)
	// })

	// t.Run("invalid service", func(t *testing.T) {
	// 	t.Parallel()

	// 	_, err := mgr.Dial(t.Context(), "Authorize", "databroker", addr)
	// 	assert.Error(t, err)
	// 	_, err = mgr.Dial(t.Context(), "authorize", "Data.Broker", addr)
	// 	assert.Error(t, err)
	// 	_, err = mgr.Listen(t.Context(), "Data.Broker", "127.0.0.1:0")
	// 	assert.Error(t, err)
	// })
}

func BenchmarkClientTLSConfig(b *testing.B) {
	mgr := NewManager(WithPreSharedKey([]byte("psk-1")))
	// derive the certificates outside the timed loop
	_, err := mgr.clientTLSConfig("authorize", "databroker")
	require.NoError(b, err)

	for b.Loop() {
		_, err := mgr.clientTLSConfig("authorize", "databroker")
		if err != nil {
			b.Fatal(err)
		}
	}
}
