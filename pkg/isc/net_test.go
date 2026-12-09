package isc

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDialListen(t *testing.T) {
	t.Parallel()

	mgr := NewManager(WithPreSharedKey([]byte("psk-1")))
	li, err := mgr.Listen(t.Context(), "databroker", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = li.Close() })

	var wg sync.WaitGroup
	wg.Go(func() {
		c1, err := li.Accept()
		assert.NoError(t, err)

		buf := make([]byte, 4)
		_, err = c1.Read(buf)
		assert.NoError(t, err)
		for i := range buf {
			buf[i]++
		}
		_, err = c1.Write(buf)
		assert.NoError(t, err)
	})
	wg.Go(func() {
		c2, err := mgr.Dial(t.Context(), "console", "databroker", li.Addr().String())
		assert.NoError(t, err)

		buf := []byte{0x01, 0x02, 0x03, 0x04}
		_, err = c2.Write(buf)
		assert.NoError(t, err)
		_, err = c2.Read(buf)
		assert.NoError(t, err)
		assert.Equal(t, []byte{0x02, 0x03, 0x04, 0x05}, buf)
	})
	wg.Wait()
}
