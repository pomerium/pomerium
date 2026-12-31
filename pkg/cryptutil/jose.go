package cryptutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/hashicorp/go-multierror"
)

// SigningKeyAlgorithms are the algorithms Pomerium signs JWT assertions with:
// one per key type supported by SignatureAlgorithmForKey.
var SigningKeyAlgorithms = []jose.SignatureAlgorithm{
	jose.ES256,
	jose.ES384,
	jose.ES512,
	jose.RS256,
	jose.MLDSA44,
	jose.MLDSA65,
	jose.MLDSA87,
}

// IDTokenAlgorithms are the algorithms identity provider ID tokens may be
// signed with. Pomerium verifies ID tokens with go-oidc, which supports only
// these.
var IDTokenAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.EdDSA,
}

// UnverifiedClaims decodes the claims of a compact-serialized JWT signed with
// one of algs into dst WITHOUT verifying its signature. Only use it for tokens
// that were already verified elsewhere or whose claims are informational.
func UnverifiedClaims(rawJWT string, algs []jose.SignatureAlgorithm, dst any) error {
	token, err := jwt.ParseSigned(rawJWT, algs)
	if err != nil {
		return err
	}
	return token.UnsafeClaimsWithoutVerification(dst)
}

// PrivateJWKFromBytes returns a jose JSON Web _Private_ Key from bytes.
func PrivateJWKFromBytes(data []byte) (*jose.JSONWebKey, error) {
	jwks, err := loadKeys(data, loadPrivateKey)
	if err != nil {
		return nil, err
	} else if len(jwks) == 0 {
		return nil, fmt.Errorf("invalid pem data")
	}
	return jwks[0], nil
}

// PrivateJWKsFromBytes returns jose JSON Web _Private_ Keys from bytes.
func PrivateJWKsFromBytes(data []byte) ([]*jose.JSONWebKey, error) {
	return loadKeys(data, loadPrivateKey)
}

// PublicJWKFromBytes returns a jose JSON Web _Public_ Key from bytes.
func PublicJWKFromBytes(data []byte) (*jose.JSONWebKey, error) {
	jwks, err := loadKeys(data, loadPublicKey)
	if err != nil {
		return nil, err
	} else if len(jwks) == 0 {
		return nil, fmt.Errorf("invalid pem data")
	}
	return jwks[0], nil
}

// PublicJWKsFromBytes returns jose JSON Web _Public_ Keys from bytes.
func PublicJWKsFromBytes(data []byte) ([]*jose.JSONWebKey, error) {
	return loadKeys(data, loadPublicKey)
}

func loadKeys(data []byte, unmarshal func([]byte) (any, error)) ([]*jose.JSONWebKey, error) {
	var jwks []*jose.JSONWebKey
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}

		key, err := unmarshal(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("unmarshal key: %w", err)
		}

		alg, err := SignatureAlgorithmForKey(key)
		if err != nil {
			return nil, err
		}

		jwk := &jose.JSONWebKey{Key: key, Use: "sig", Algorithm: string(alg)}
		thumbprint, err := jwk.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("computing thumbprint: %w", err)
		}
		jwk.KeyID = hex.EncodeToString(thumbprint)
		jwks = append(jwks, jwk)
	}
	return jwks, nil
}

func loadPrivateKey(b []byte) (any, error) {
	var wrappedErr error
	var err error
	var key any

	if key, err = x509.ParseECPrivateKey(b); err == nil {
		return key, nil
	}
	wrappedErr = multierror.Append(wrappedErr, err)

	if key, err = x509.ParsePKCS1PrivateKey(b); err == nil {
		return key, nil
	}
	wrappedErr = multierror.Append(wrappedErr, err)

	if key, err = x509.ParsePKCS8PrivateKey(b); err == nil {
		return key, nil
	}
	wrappedErr = multierror.Append(wrappedErr, err)

	return nil, fmt.Errorf("couldn't load private key: %w", wrappedErr)
}

func loadPublicKey(b []byte) (any, error) {
	var wrappedErr error
	var err error
	var key any

	if key, err = loadPrivateKey(b); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("private key is unsupported type")
		}
		return signer.Public(), nil
	}
	wrappedErr = multierror.Append(wrappedErr, err)

	if key, err = x509.ParsePKIXPublicKey(b); err == nil {
		return key, nil
	}
	wrappedErr = multierror.Append(wrappedErr, err)

	if key, err = x509.ParseCertificate(b); err == nil {
		return key, nil
	}
	wrappedErr = multierror.Append(wrappedErr, err)

	return nil, fmt.Errorf("couldn't load public key: %w", wrappedErr)
}

// SignatureAlgorithmForKey returns the signature algorithm for the given key.
func SignatureAlgorithmForKey(key any) (jose.SignatureAlgorithm, error) {
	switch key := key.(type) {
	case *ecdsa.PrivateKey:
		return signatureAlgorithmForCurve(key.Curve)
	case *ecdsa.PublicKey:
		return signatureAlgorithmForCurve(key.Curve)
	case *rsa.PrivateKey, *rsa.PublicKey:
		return jose.RS256, nil
	case *mldsa.PrivateKey:
		return jose.SignatureAlgorithm(key.PublicKey().Parameters().String()), nil
	case *mldsa.PublicKey:
		return jose.SignatureAlgorithm(key.Parameters().String()), nil
	default:
		return "", fmt.Errorf("crypto: unsupported key type for signing: %T", key)
	}
}

func signatureAlgorithmForCurve(curve elliptic.Curve) (jose.SignatureAlgorithm, error) {
	switch curve {
	case elliptic.P256():
		return jose.ES256, nil
	case elliptic.P384():
		return jose.ES384, nil
	case elliptic.P521():
		return jose.ES512, nil
	default:
		return "", fmt.Errorf("crypto: unsupported elliptic curve for signing: %s", curve.Params().Name)
	}
}
