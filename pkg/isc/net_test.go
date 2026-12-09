package isc

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// whoamiServer listens for service and replies to each connection with the
// calling service's name, as reported by PeerService. It returns the listener's
// address.
func whoamiServer(t *testing.T, mgr *Manager, service string) string {
	t.Helper()

	li, err := mgr.Listen(t.Context(), service, "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { li.Close() })

	go func() {
		for {
			conn, err := li.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				caller, err := PeerService(conn)
				if err != nil {
					return
				}
				_, _ = fmt.Fprintln(conn, caller)
			}()
		}
	}()

	return li.Addr().String()
}

// whoami dials to at addr as from and returns the caller name the server saw.
func whoami(ctx context.Context, mgr *Manager, from, to, addr string) (string, error) {
	conn, err := mgr.Dial(ctx, from, to, addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return readWhoami(conn)
}

func readWhoami(conn net.Conn) (string, error) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	return strings.TrimSpace(line), err
}

func TestDialListen(t *testing.T) {
	t.Parallel()

	mgr := NewManager(WithPreSharedKey([]byte("psk-1")))
	addr := whoamiServer(t, mgr, "databroker")

	t.Run("ok", func(t *testing.T) {
		t.Parallel()

		conn, err := mgr.Dial(t.Context(), "authorize", "databroker", addr)
		require.NoError(t, err)
		defer conn.Close()

		caller, err := readWhoami(conn)
		require.NoError(t, err)
		assert.Equal(t, "authorize", caller, "server should see the calling service")

		callee, err := PeerService(conn)
		require.NoError(t, err)
		assert.Equal(t, "databroker", callee, "client should see the called service")

		state := conn.(*tls.Conn).ConnectionState()
		assert.Equal(t, uint16(tls.VersionTLS13), state.Version)
	})

	t.Run("caller identity", func(t *testing.T) {
		t.Parallel()

		for _, from := range []string{"authenticate", "proxy", "databroker"} {
			caller, err := whoami(t.Context(), mgr, from, "databroker", addr)
			require.NoError(t, err)
			assert.Equal(t, from, caller)
		}
	})

	t.Run("different pre-shared key", func(t *testing.T) {
		t.Parallel()

		other := NewManager(WithPreSharedKey([]byte("psk-2")))
		_, err := whoami(t.Context(), other, "authorize", "databroker", addr)
		assert.Error(t, err)
	})

	t.Run("wrong service", func(t *testing.T) {
		t.Parallel()

		// The server presents the databroker certificate, so a client expecting
		// proxy rejects it.
		_, err := whoami(t.Context(), mgr, "authorize", "proxy", addr)
		assert.Error(t, err)
	})

	t.Run("no client certificate", func(t *testing.T) {
		t.Parallel()

		cfg, err := mgr.clientTLSConfig("authorize", "databroker")
		require.NoError(t, err)
		cfg.Certificates = nil

		conn, err := tls.Dial("tcp", addr, cfg)
		if err == nil {
			// In TLS 1.3 the server's rejection of the client certificate
			// arrives after the client's handshake completes.
			_, err = readWhoami(conn)
			conn.Close()
		}
		assert.Error(t, err)
	})

	t.Run("invalid service", func(t *testing.T) {
		t.Parallel()

		_, err := mgr.Dial(t.Context(), "Authorize", "databroker", addr)
		assert.Error(t, err)
		_, err = mgr.Dial(t.Context(), "authorize", "Data.Broker", addr)
		assert.Error(t, err)
		_, err = mgr.Listen(t.Context(), "Data.Broker", "127.0.0.1:0")
		assert.Error(t, err)
	})
}

func TestPeerService(t *testing.T) {
	t.Parallel()

	_, err := PeerService(nil)
	assert.Error(t, err, "non-TLS connections should be rejected")

	mgr := NewManager(WithPreSharedKey([]byte("psk-1")))
	server, err := mgr.ServerCertificate("databroker")
	require.NoError(t, err)

	service, err := peerService(tls.ConnectionState{PeerCertificates: []*x509.Certificate{server.Certificate()}})
	require.NoError(t, err)
	assert.Equal(t, "databroker", service)

	_, err = peerService(tls.ConnectionState{})
	assert.Error(t, err, "missing peer certificate should be rejected")

	_, err = peerService(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{DNSNames: []string{"databroker.example.com"}}}})
	assert.Error(t, err, "names outside the service domain should be rejected")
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
