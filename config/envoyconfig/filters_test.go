package envoyconfig

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtAuthzTokenLongSharedKey(t *testing.T) {
	t.Parallel()

	token, err := ExtAuthzToken(make([]byte, 8161))
	require.NoError(t, err)
	assert.Len(t, token, 44)
}
