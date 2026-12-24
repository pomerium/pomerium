package filemgr

import (
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zeebo/xxh3"
)

func TestGetFileNameWithBytesHash(t *testing.T) {
	t.Parallel()

	assert.Equal(t, fmt.Sprintf("example-%016x.crt", xxh3.Hash(nil)), GetFileNameWithBytesHash("example.crt", nil))
	assert.Equal(t, fmt.Sprintf("example-%016x.crt", xxh3.Hash([]byte("pomerium"))), GetFileNameWithBytesHash("example.crt", []byte("pomerium")))
	assert.Equal(t, fmt.Sprintf("example-%016x", xxh3.Hash([]byte{0, 0, 0})), GetFileNameWithBytesHash("example", []byte{0, 0, 0}))
	assert.Equal(t, fmt.Sprintf("a.b-%016x.pem", xxh3.Hash([]byte("cert"))), GetFileNameWithBytesHash("a.b.pem", []byte("cert")))
	assert.NotEqual(t, GetFileNameWithBytesHash("example.crt", []byte("a")), GetFileNameWithBytesHash("example.crt", []byte("b")))
}

func BenchmarkGetFileNameWithBytesHash(b *testing.B) {
	bs := make([]byte, 1024*128)
	_, err := rand.Read(bs)
	require.NoError(b, err)

	b.ResetTimer()
	for b.Loop() {
		GetFileNameWithBytesHash("example.crt", bs)
	}
}
