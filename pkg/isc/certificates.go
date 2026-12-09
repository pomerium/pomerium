package isc

import (
	"crypto"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"time"
)

// Domain is the DNS domain for service names. The .internal TLD is reserved
// by ICANN for private use, so it will never resolve on the public internet.
const Domain = "pomerium.internal"

// serviceRE matches a lowercase DNS label (RFC 1123).
var serviceRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ServiceDNSName returns the DNS name for a service, e.g.
// "databroker" -> "databroker.pomerium.internal".
func ServiceDNSName(service string) (string, error) {
	if !serviceRE.MatchString(service) {
		return "", fmt.Errorf("isc: invalid service name %q: must be a lowercase DNS label", service)
	}
	return service + "." + Domain, nil
}

var (
	notBefore = time.Date(2022, 12, 1, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(2050, 12, 1, 0, 0, 0, 0, time.UTC)
)

type CertificateAuthority struct {
	certificate *x509.Certificate
	privateKey  *mldsa.PrivateKey
}

func (ca *CertificateAuthority) Certificate() *x509.Certificate {
	return ca.certificate
}

// CertificateAuthority returns the Certificate Authority.
func (mgr *Manager) CertificateAuthority() (*CertificateAuthority, error) {
	cert, err := mgr.getOrGenerateCertificate([2]string{"certificate-authority", ""}, func() (*generatedCertificate, error) {
		if len(mgr.cfg.preSharedKey) == 0 {
			return nil, fmt.Errorf("isc: the pre-shared-key must be set to generate the certificate authority")
		}

		seed, err := hkdf.Key(sha256.New, mgr.cfg.preSharedKey, nil, "isc/certificate-authority", mldsa.PrivateKeySize)
		if err != nil {
			return nil, fmt.Errorf("isc: error deriving seed for certificate authority: %w", err)
		}

		privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if err != nil {
			return nil, fmt.Errorf("isc: error deriving private key for certificate authority: %w", err)
		}

		serialNumber, err := mgr.SerialNumber("certificate-authority")
		if err != nil {
			return nil, fmt.Errorf("isc: error deriving serial number for certificate authority: %w", err)
		}

		cert := &x509.Certificate{
			SerialNumber:          serialNumber,
			Subject:               pkix.Name{Organization: []string{"Pomerium"}, CommonName: "Pomerium PSK CA"},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, privateKey.PublicKey(), deterministicSigner{privateKey})
		if err != nil {
			return nil, fmt.Errorf("isc: error creating certificate authority: %w", err)
		}

		cert, err = x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("isc: error parsing certificate authority: %w", err)
		}

		return &generatedCertificate{certificate: cert, privateKey: privateKey}, nil
	})
	if err != nil {
		return nil, err
	}

	return &CertificateAuthority{
		certificate: cert.certificate,
		privateKey:  cert.privateKey,
	}, nil
}

type ServerCertificate struct {
	certificate *x509.Certificate
	privateKey  *mldsa.PrivateKey
}

func (cert *ServerCertificate) Certificate() *x509.Certificate {
	return cert.certificate
}

func (cert *ServerCertificate) PrivateKey() *mldsa.PrivateKey {
	return cert.privateKey
}

// ServerCertificate generates a server certificate for the given service.
func (mgr *Manager) ServerCertificate(service string) (*ServerCertificate, error) {
	ca, err := mgr.CertificateAuthority()
	if err != nil {
		return nil, err
	}

	cert, err := mgr.getOrGenerateCertificate([2]string{"server-certificate", service}, func() (*generatedCertificate, error) {
		if len(mgr.cfg.preSharedKey) == 0 {
			return nil, fmt.Errorf("isc: the pre-shared-key must be set to generate server certificates")
		}

		dnsName, err := ServiceDNSName(service)
		if err != nil {
			return nil, err
		}

		seed, err := hkdf.Key(sha256.New, mgr.cfg.preSharedKey, nil, fmt.Sprintf("isc/server-certificate/%s", service), mldsa.PrivateKeySize)
		if err != nil {
			return nil, fmt.Errorf("isc: error deriving seed for server certificate: %w", err)
		}

		privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if err != nil {
			return nil, fmt.Errorf("isc: error deriving private key for server certificate: %w", err)
		}

		serialNumber, err := mgr.SerialNumber(fmt.Sprintf("server-certificate/%s", service))
		if err != nil {
			return nil, fmt.Errorf("isc: error deriving serial number for server certificate: %w", err)
		}

		cert := &x509.Certificate{
			SerialNumber:          serialNumber,
			Subject:               pkix.Name{Organization: []string{"Pomerium"}, CommonName: dnsName},
			DNSNames:              []string{dnsName},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca.certificate, privateKey.PublicKey(), deterministicSigner{ca.privateKey})
		if err != nil {
			return nil, fmt.Errorf("isc: error creating server certificate: %w", err)
		}

		cert, err = x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("isc: error parsing server certificate: %w", err)
		}

		return &generatedCertificate{certificate: cert, privateKey: privateKey}, nil
	})
	if err != nil {
		return nil, err
	}

	return &ServerCertificate{
		certificate: cert.certificate,
		privateKey:  cert.privateKey,
	}, nil
}

type ClientCertificate struct {
	certificate *x509.Certificate
	privateKey  *mldsa.PrivateKey
}

func (cert *ClientCertificate) Certificate() *x509.Certificate {
	return cert.certificate
}

func (cert *ClientCertificate) PrivateKey() *mldsa.PrivateKey {
	return cert.privateKey
}

// ClientCertificate generates a client certificate for the given service.
func (mgr *Manager) ClientCertificate(service string) (*ClientCertificate, error) {
	ca, err := mgr.CertificateAuthority()
	if err != nil {
		return nil, err
	}

	cert, err := mgr.getOrGenerateCertificate([2]string{"client-certificate", service}, func() (*generatedCertificate, error) {
		if len(mgr.cfg.preSharedKey) == 0 {
			return nil, fmt.Errorf("isc: the pre-shared-key must be set to generate client certificates")
		}

		dnsName, err := ServiceDNSName(service)
		if err != nil {
			return nil, err
		}

		seed, err := hkdf.Key(sha256.New, mgr.cfg.preSharedKey, nil, fmt.Sprintf("isc/client-certificate/%s", service), mldsa.PrivateKeySize)
		if err != nil {
			return nil, fmt.Errorf("isc: error deriving seed for client certificate: %w", err)
		}

		privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if err != nil {
			return nil, fmt.Errorf("isc: error deriving private key for client certificate: %w", err)
		}

		serialNumber, err := mgr.SerialNumber(fmt.Sprintf("client-certificate/%s", service))
		if err != nil {
			return nil, fmt.Errorf("isc: error deriving serial number for client certificate: %w", err)
		}

		cert := &x509.Certificate{
			SerialNumber:          serialNumber,
			Subject:               pkix.Name{Organization: []string{"Pomerium"}, CommonName: dnsName},
			DNSNames:              []string{dnsName},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca.certificate, privateKey.PublicKey(), deterministicSigner{ca.privateKey})
		if err != nil {
			return nil, fmt.Errorf("isc: error creating client certificate: %w", err)
		}

		cert, err = x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("isc: error parsing client certificate: %w", err)
		}

		return &generatedCertificate{certificate: cert, privateKey: privateKey}, nil
	})
	if err != nil {
		return nil, err
	}

	return &ClientCertificate{
		certificate: cert.certificate,
		privateKey:  cert.privateKey,
	}, nil
}

// SerialNumber derives a 128-bit positive serial number from the pre-shared key
// and name. The same pre-shared key and name always yield the same serial number.
func (mgr *Manager) SerialNumber(name string) (*big.Int, error) {
	b, err := hkdf.Key(sha256.New, mgr.cfg.preSharedKey, nil, "isc/serial-number/"+name, 16)
	if err != nil {
		return nil, err
	}
	b[0] &= 0x7f // serial numbers must be positive (RFC 5280)
	b[0] |= 0x40 // and non-zero, with a fixed-length encoding
	return new(big.Int).SetBytes(b), nil
}

func (mgr *Manager) getOrGenerateCertificate(key [2]string, fn func() (*generatedCertificate, error)) (*generatedCertificate, error) {
	mgr.mu.RLock()
	cert, ok := mgr.certificateCache[key]
	mgr.mu.RUnlock()
	if ok {
		return cert, nil
	}

	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	cert, ok = mgr.certificateCache[key]
	if ok {
		return cert, nil
	}

	cert, err := fn()
	if err != nil {
		return nil, err
	}
	mgr.certificateCache[key] = cert
	return cert, nil
}

// deterministicSigner signs with ML-DSA's deterministic variant so that the
// same key and message always produce the same signature. The default Sign is
// hedged (randomized) even though it ignores its io.Reader.
type deterministicSigner struct {
	*mldsa.PrivateKey
}

func (s deterministicSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.PrivateKey.SignDeterministic(message, opts)
}
