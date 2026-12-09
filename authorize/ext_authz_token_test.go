package authorize

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func TestExtAuthzTokenFollowsConfig(t *testing.T) {
	t.Parallel()

	newConfig := func(sharedKey string) *config.Config {
		return config.New(&config.Options{
			AuthenticateURLString: "https://authN.example.com",
			DataBroker:            config.DataBrokerOptions{ServiceURL: "https://databroker.example.com"},
			CookieSecret:          cryptutil.NewBase64Key(),
			SharedKey:             sharedKey,
		})
	}
	token := func(sharedKey string) []byte {
		key, err := base64.StdEncoding.DecodeString(sharedKey)
		require.NoError(t, err)
		token, err := envoyconfig.ExtAuthzToken(key)
		require.NoError(t, err)
		return []byte(token)
	}

	key1, key2 := cryptutil.NewBase64Key(), cryptutil.NewBase64Key()
	a, err := New(t.Context(), newConfig(key1))
	require.NoError(t, err)
	assert.Equal(t, token(key1), *a.extAuthzToken.Load())

	state := a.state.Load()
	cfg := newConfig(key2)
	cfg.Options.SigningKey = "-"
	a.OnConfigChange(t.Context(), cfg)
	require.Same(t, state, a.state.Load(), "state should fail to build")
	assert.Equal(t, token(key2), *a.extAuthzToken.Load())

	a.OnConfigChange(t.Context(), newConfig("-"))
	assert.Equal(t, token(key2), *a.extAuthzToken.Load())
}
