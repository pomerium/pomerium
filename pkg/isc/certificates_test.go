package isc

import (
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCertificateAuthority(t *testing.T) {
	t.Parallel()

	ca1, err := NewManager(WithPreSharedKey([]byte("psk-1"))).CertificateAuthority()
	require.NoError(t, err)
	ca2, err := NewManager(WithPreSharedKey([]byte("psk-1"))).CertificateAuthority()
	require.NoError(t, err)
	ca3, err := NewManager(WithPreSharedKey([]byte("psk-2"))).CertificateAuthority()
	require.NoError(t, err)

	assert.Equal(t, ca1.Certificate.Raw, ca2.Certificate.Raw, "same pre-shared key should produce the same certificate")
	assert.Equal(t, ca1.PrivateKey.Bytes(), ca2.PrivateKey.Bytes(), "same pre-shared key should produce the same private key")
	assert.NotEqual(t, ca1.Certificate.Raw, ca3.Certificate.Raw, "different pre-shared keys should produce different certificates")

	assert.True(t, ca1.Certificate.IsCA)
	assert.Equal(t, x509.MLDSA87, ca1.Certificate.SignatureAlgorithm)
	assert.Equal(t, 1, ca1.Certificate.SerialNumber.Sign())
	assert.NoError(t, ca1.Certificate.CheckSignatureFrom(ca1.Certificate))
}

func TestLeafCertificates(t *testing.T) {
	t.Parallel()

	mgr := NewManager(WithPreSharedKey([]byte("psk-1")))
	ca, err := mgr.CertificateAuthority()
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate)

	server, err := mgr.ServerCertificate("databroker")
	require.NoError(t, err)
	assert.Equal(t, []string{"databroker.pomerium.internal"}, server.DNSNames)
	assert.Equal(t, "databroker.pomerium.internal", server.Subject.CommonName)
	assert.False(t, server.IsCA)
	assert.Zero(t, server.KeyUsage&x509.KeyUsageCertSign)
	assert.NoError(t, server.VerifyHostname("databroker.pomerium.internal"))
	_, err = server.Verify(x509.VerifyOptions{
		DNSName:     "databroker.pomerium.internal",
		Roots:       roots,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CurrentTime: notBefore.AddDate(1, 0, 0),
	})
	assert.NoError(t, err)
	assert.True(t, server.PrivateKey.PublicKey().Equal(server.PublicKey))

	client, err := mgr.ClientCertificate("authorize")
	require.NoError(t, err)
	assert.Equal(t, []string{"authorize.pomerium.internal"}, client.DNSNames)
	_, err = client.Verify(x509.VerifyOptions{
		Roots:       roots,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime: notBefore.AddDate(1, 0, 0),
	})
	assert.NoError(t, err)

	server2, err := NewManager(WithPreSharedKey([]byte("psk-1"))).ServerCertificate("databroker")
	require.NoError(t, err)
	assert.Equal(t, server.Raw, server2.Raw, "same pre-shared key should produce the same server certificate")

	for _, invalid := range []string{"", "Databroker", "data.broker", "-databroker", "data/broker"} {
		_, err := mgr.ServerCertificate(invalid)
		assert.Error(t, err, "service %q should be rejected", invalid)
	}
}
