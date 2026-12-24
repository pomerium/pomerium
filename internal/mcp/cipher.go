package mcp

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func getCipher(
	cfg *config.Config,
) (cipher.AEAD, error) {
	secret, err := cfg.Options.GetSharedKey()
	if err != nil {
		return nil, fmt.Errorf("shared key: %w", err)
	}

	key, err := hkdf.Key(sha256.New, secret, nil, "model-context-protocol", cryptutil.DefaultKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	cipher, err := cryptutil.NewAEADCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aead cipher: %w", err)
	}
	return cipher, nil
}
