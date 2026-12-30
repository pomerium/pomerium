// Package hpke contains functions for working with Hybrid Public Key Encryption.
package hpke

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
)

// RFC 9180 HPKE parameters for Auth mode (0x02) with:
//   - KEM:  DHKEM(X25519, HKDF-SHA256) (0x0020)
//   - KDF:  HKDF-SHA256                (0x0001)
//   - AEAD: ChaCha20Poly1305           (0x0003)
//
// The Go standard library crypto/hpke package currently only implements Base
// mode (0x00), so Auth mode is implemented directly using standard library
// crypto/ecdh and crypto/hkdf with golang.org/x/crypto/chacha20poly1305.
const (
	versionLabel  = "HPKE-v1"
	modeAuth      = byte(0x02)
	x25519KeySize = 32
	secretSize    = 32

	kemSuiteID    = "KEM\x00\x20"
	suiteID       = "HPKE\x00\x20\x00\x01\x00\x03"
	kdfExpandInfo = "pomerium/hpke"
)

// PrivateKey is an HPKE private key.
type PrivateKey struct {
	key *ecdh.PrivateKey
}

// DerivePrivateKey derives a private key from a seed. The same seed will always result in the same private key.
func DerivePrivateKey(seed []byte) *PrivateKey {
	data, err := hkdf.Key(sha256.New, seed, nil, kdfExpandInfo, x25519KeySize)
	if err != nil {
		panic(fmt.Sprintf("hpke: hkdf key derivation failed: %v", err))
	}
	dkpPRK := labeledExtract(kemSuiteID, nil, "dkp_prk", data)
	skBytes := labeledExpand(kemSuiteID, dkpPRK, "sk", nil, x25519KeySize)
	key, err := ecdh.X25519().NewPrivateKey(skBytes)
	if err != nil {
		panic(fmt.Sprintf("hpke: failed to derive private key: %v", err))
	}
	return &PrivateKey{key: key}
}

// GeneratePrivateKey generates an HPKE private key.
func GeneratePrivateKey() (*PrivateKey, error) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{key: privateKey}, nil
}

// PrivateKeyFromString takes a string and returns a PrivateKey.
func PrivateKeyFromString(raw string) (*PrivateKey, error) {
	bs, err := decode(raw)
	if err != nil {
		return nil, err
	}

	key, err := ecdh.X25519().NewPrivateKey(bs)
	if err != nil {
		return nil, err
	}

	return &PrivateKey{key: key}, nil
}

// PublicKey returns the public key for the private key.
func (key *PrivateKey) PublicKey() *PublicKey {
	if key == nil || key.key == nil {
		return nil
	}

	return &PublicKey{key: key.key.PublicKey()}
}

// MarshalJSON returns the JSON Web Key representation of the private key.
func (key *PrivateKey) MarshalJSON() ([]byte, error) {
	return json.Marshal(JWK{
		Type:  jwkType,
		ID:    jwkID,
		Curve: jwkCurve,
		X:     key.PublicKey().String(),
		D:     key.String(),
	})
}

// String converts the private key into a string.
func (key *PrivateKey) String() string {
	if key == nil || key.key == nil {
		return ""
	}

	return base64.RawStdEncoding.EncodeToString(key.key.Bytes())
}

// PublicKey is an HPKE public key.
type PublicKey struct {
	key *ecdh.PublicKey
}

// PublicKeyFromBytes converts raw bytes into a public key.
func PublicKeyFromBytes(raw []byte) (*PublicKey, error) {
	key, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, err
	}

	return &PublicKey{key: key}, nil
}

// PublicKeyFromString converts a string into a public key.
func PublicKeyFromString(raw string) (*PublicKey, error) {
	bs, err := decode(raw)
	if err != nil {
		return nil, err
	}

	return PublicKeyFromBytes(bs)
}

// Equals returns true if the two keys are equivalent.
func (key *PublicKey) Equals(other *PublicKey) bool {
	if key == nil && other == nil {
		return true
	} else if key == nil || other == nil {
		return false
	}

	if key.key == nil && other.key == nil {
		return true
	} else if key.key == nil || other.key == nil {
		return false
	}
	return key.key.Equal(other.key)
}

// Bytes returns the public key as raw bytes.
func (key *PublicKey) Bytes() []byte {
	if key == nil || key.key == nil {
		return nil
	}

	return key.key.Bytes()
}

// MarshalJSON returns the JSON Web Key representation of the public key.
func (key *PublicKey) MarshalJSON() ([]byte, error) {
	return json.Marshal(JWK{
		Type:  jwkType,
		ID:    jwkID,
		Curve: jwkCurve,
		X:     key.String(),
	})
}

// String converts a public key into a string.
func (key *PublicKey) String() string {
	if key == nil || key.key == nil {
		return ""
	}

	return encode(key.key.Bytes())
}

// Seal encrypts a message using RFC 9180 HPKE Auth mode (sender-authenticated)
// with X25519, HKDF-SHA256, and ChaCha20Poly1305.
func Seal(
	senderPrivateKey *PrivateKey,
	receiverPublicKey *PublicKey,
	message []byte,
) (sealed []byte, err error) {
	if senderPrivateKey == nil || senderPrivateKey.key == nil {
		return nil, fmt.Errorf("hpke: sender private key cannot be nil")
	}
	if receiverPublicKey == nil || receiverPublicKey.key == nil {
		return nil, fmt.Errorf("hpke: receiver public key cannot be nil")
	}

	enc, sharedSecret, err := authEncap(receiverPublicKey.key, senderPrivateKey.key)
	if err != nil {
		return nil, fmt.Errorf("hpke: error encapsulating key: %w", err)
	}

	aead, nonce := newAuthAEAD(sharedSecret)
	return aead.Seal(enc, nonce, message, nil), nil
}

// Open decrypts and authenticates a message sealed with RFC 9180 HPKE Auth
// mode (sender-authenticated) using X25519, HKDF-SHA256, and ChaCha20Poly1305.
func Open(
	receiverPrivateKey *PrivateKey,
	senderPublicKey *PublicKey,
	sealed []byte,
) (message []byte, err error) {
	if receiverPrivateKey == nil || receiverPrivateKey.key == nil {
		return nil, fmt.Errorf("hpke: receiver private key cannot be nil")
	}
	if senderPublicKey == nil || senderPublicKey.key == nil {
		return nil, fmt.Errorf("hpke: sender public key cannot be nil")
	}

	if len(sealed) < x25519KeySize {
		return nil, fmt.Errorf("hpke: invalid sealed message")
	}
	enc, ciphertext := sealed[:x25519KeySize], sealed[x25519KeySize:]

	sharedSecret, err := authDecap(enc, receiverPrivateKey.key, senderPublicKey.key)
	if err != nil {
		return nil, fmt.Errorf("hpke: error decapsulating key: %w", err)
	}

	aead, nonce := newAuthAEAD(sharedSecret)
	message, err = aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("hpke: error opening sealed message: %w", err)
	}

	return message, nil
}

func authEncap(pkR *ecdh.PublicKey, skS *ecdh.PrivateKey) (enc, sharedSecret []byte, err error) {
	skE, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	dh1, err := skE.ECDH(pkR)
	if err != nil {
		return nil, nil, err
	}
	dh2, err := skS.ECDH(pkR)
	if err != nil {
		return nil, nil, err
	}

	enc = skE.PublicKey().Bytes()
	return enc, authSharedSecret(dh1, dh2, enc, pkR.Bytes(), skS.PublicKey().Bytes()), nil
}

func authDecap(enc []byte, skR *ecdh.PrivateKey, pkS *ecdh.PublicKey) ([]byte, error) {
	pkE, err := ecdh.X25519().NewPublicKey(enc)
	if err != nil {
		return nil, err
	}
	dh1, err := skR.ECDH(pkE)
	if err != nil {
		return nil, err
	}
	dh2, err := skR.ECDH(pkS)
	if err != nil {
		return nil, err
	}

	return authSharedSecret(dh1, dh2, enc, skR.PublicKey().Bytes(), pkS.Bytes()), nil
}

func authSharedSecret(dh1, dh2, enc, pkR, pkS []byte) []byte {
	dh := slices.Concat(dh1, dh2)
	kemContext := slices.Concat(enc, pkR, pkS)
	eaePRK := labeledExtract(kemSuiteID, nil, "eae_prk", dh)
	return labeledExpand(kemSuiteID, eaePRK, "shared_secret", kemContext, secretSize)
}

func newAuthAEAD(sharedSecret []byte) (cipher.AEAD, []byte) {
	pskIDHash := labeledExtract(suiteID, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(suiteID, nil, "info_hash", nil)
	ksContext := slices.Concat([]byte{modeAuth}, pskIDHash, infoHash)

	secret := labeledExtract(suiteID, sharedSecret, "secret", nil)
	key := labeledExpand(suiteID, secret, "key", ksContext, chacha20poly1305.KeySize)
	nonce := labeledExpand(suiteID, secret, "base_nonce", ksContext, chacha20poly1305.NonceSize)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(fmt.Sprintf("hpke: failed to create aead: %v", err))
	}
	return aead, nonce
}

func labeledExtract(suiteID string, salt []byte, label string, ikm []byte) []byte {
	labeledIKM := make([]byte, 0, len(versionLabel)+len(suiteID)+len(label)+len(ikm))
	labeledIKM = append(labeledIKM, versionLabel...)
	labeledIKM = append(labeledIKM, suiteID...)
	labeledIKM = append(labeledIKM, label...)
	labeledIKM = append(labeledIKM, ikm...)

	prk, err := hkdf.Extract(sha256.New, labeledIKM, salt)
	if err != nil {
		panic(fmt.Sprintf("hpke: hkdf extract failed: %v", err))
	}
	return prk
}

func labeledExpand(suiteID string, prk []byte, label string, info []byte, length uint16) []byte {
	labeledInfo := make([]byte, 2, 2+len(versionLabel)+len(suiteID)+len(label)+len(info))
	binary.BigEndian.PutUint16(labeledInfo[:2], length)
	labeledInfo = append(labeledInfo, versionLabel...)
	labeledInfo = append(labeledInfo, suiteID...)
	labeledInfo = append(labeledInfo, label...)
	labeledInfo = append(labeledInfo, info...)

	out, err := hkdf.Expand(sha256.New, prk, string(labeledInfo), int(length))
	if err != nil {
		panic(fmt.Sprintf("hpke: hkdf expand failed: %v", err))
	}
	return out
}

func decode(raw string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(raw)
}

func encode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}
