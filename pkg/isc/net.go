package isc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
)

// Dial establishes a connection from one service to another.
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
	}, nil
}
