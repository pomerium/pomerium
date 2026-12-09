package isc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
)

// Dial establishes a connection from one service to another.
//
// The connection uses mutual TLS: the server must present the server
// certificate for to, and the client presents the client certificate for from.
// Both are issued by the certificate authority derived from the pre-shared key.
func (mgr *Manager) Dial(ctx context.Context, from, to, addr string) (net.Conn, error) {
	cfg, err := mgr.clientTLSConfig(from, to)
	if err != nil {
		return nil, err
	}

	dialer := &tls.Dialer{Config: cfg}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("isc: error dialing %s from %s at %s: %w", to, from, addr, err)
	}
	return conn, nil
}

// Listen starts a listener for a service.
//
// Accepted connections use mutual TLS: the listener presents the server
// certificate for service, and clients must present a client certificate for
// a service. Both are issued by the certificate authority derived from the
// pre-shared key. Use PeerService to find out which service is calling. The
// TLS handshake runs on the first Read or Write of an accepted connection.
func (mgr *Manager) Listen(ctx context.Context, service, addr string) (net.Listener, error) {
	cfg, err := mgr.serverTLSConfig(service)
	if err != nil {
		return nil, err
	}

	var lc net.ListenConfig
	li, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("isc: error listening for %s on %s: %w", service, addr, err)
	}
	return tls.NewListener(li, cfg), nil
}

func (mgr *Manager) clientTLSConfig(from, to string) (*tls.Config, error) {
	dnsName, err := ServiceDNSName(to)
	if err != nil {
		return nil, err
	}

	ca, err := mgr.CertificateAuthority()
	if err != nil {
		return nil, err
	}

	cert, err := mgr.ClientCertificate(from)
	if err != nil {
		return nil, err
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())

	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: dnsName,
		RootCAs:    roots,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{cert.Certificate().Raw},
			PrivateKey:  cert.PrivateKey(),
			Leaf:        cert.Certificate(),
		}},
	}, nil
}

func (mgr *Manager) serverTLSConfig(service string) (*tls.Config, error) {
	ca, err := mgr.CertificateAuthority()
	if err != nil {
		return nil, err
	}

	cert, err := mgr.ServerCertificate(service)
	if err != nil {
		return nil, err
	}

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca.Certificate())

	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAs,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{cert.Certificate().Raw},
			PrivateKey:  cert.PrivateKey(),
			Leaf:        cert.Certificate(),
		}},
		// The chain has already been verified against the CA by the time this
		// runs. Also require the client certificate to name a service.
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := peerService(cs)
			return err
		},
	}, nil
}

// PeerService returns the service on the other end of a connection returned by
// Dial or accepted from a Listen listener: the caller for a server, or the
// service being called for a client. It runs the TLS handshake if it has not
// run yet.
func PeerService(conn net.Conn) (string, error) {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return "", fmt.Errorf("isc: connection is not a TLS connection")
	}
	if err := tlsConn.Handshake(); err != nil {
		return "", fmt.Errorf("isc: error during TLS handshake: %w", err)
	}
	return peerService(tlsConn.ConnectionState())
}

func peerService(cs tls.ConnectionState) (string, error) {
	if len(cs.PeerCertificates) == 0 {
		return "", fmt.Errorf("isc: no peer certificate")
	}
	dnsNames := cs.PeerCertificates[0].DNSNames
	if len(dnsNames) != 1 {
		return "", fmt.Errorf("isc: peer certificate must have exactly one DNS name, got %d", len(dnsNames))
	}
	service, ok := strings.CutSuffix(dnsNames[0], "."+Domain)
	if !ok || !serviceRE.MatchString(service) {
		return "", fmt.Errorf("isc: peer certificate DNS name %q is not a service name", dnsNames[0])
	}
	return service, nil
}
