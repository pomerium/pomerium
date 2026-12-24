package mcp

import (
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
)

// Other replicas and earlier releases issue tokens with this key.
func TestGetCipher(t *testing.T) {
	c, err := getCipher(&config.Config{Options: &config.Options{
		SharedKey: base64.StdEncoding.EncodeToString([]byte("12345678901234567890123456789012")),
	}})
	require.NoError(t, err)

	ciphertext := c.Seal(nil, make([]byte, c.NonceSize()), []byte("example"), nil)
	assert.Equal(t, "247b87fa647cd55d7ef07350ab9bdf1a67b0c321398ef4", hex.EncodeToString(ciphertext))
}
