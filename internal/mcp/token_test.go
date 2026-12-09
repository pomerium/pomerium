package mcp

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/opaquetoken"
	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func newTokenTestHandler(t *testing.T) *Handler {
	t.Helper()
	testCipher, err := cryptutil.NewAEADCipher(cryptutil.NewKey())
	require.NoError(t, err)
	return &Handler{cipher: testCipher}
}

func TestAccessTokenPrefix(t *testing.T) {
	srv := newTokenTestHandler(t)
	expires := time.Now().Add(time.Hour)

	t.Run("prefixed", func(t *testing.T) {
		tok, err := srv.GetHostBoundAccessToken("session-1", 42, expires, "mcp.example.com")
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(tok, "pom_mat_"), "got %q", tok)

		id, version, err := srv.GetSessionAndVersionFromAccessToken(tok, "mcp.example.com")
		require.NoError(t, err)
		assert.Equal(t, "session-1", id)
		assert.Equal(t, uint64(42), version)
	})

	t.Run("bare", func(t *testing.T) {
		bare, err := opaquetoken.Seal(opaquetoken.TypeAccess, "session-2", expires, "mcp.example.com", srv.cipher, 7)
		require.NoError(t, err)
		require.False(t, strings.HasPrefix(bare, accessTokenPrefix))

		id, version, err := srv.GetSessionAndVersionFromAccessToken(bare, "mcp.example.com")
		require.NoError(t, err)
		assert.Equal(t, "session-2", id)
		assert.Equal(t, uint64(7), version)
	})
}

// TestNewAccessTokensOpensHandlerTokens checks that AccessTokens built from a
// config open the access tokens that a Handler built from the same config
// issues.
func TestNewAccessTokensOpensHandlerTokens(t *testing.T) {
	t.Parallel()

	cfg := config.New(config.NewDefaultOptions())
	cfg.Options.SharedKey = cryptutil.NewBase64Key()
	h, err := New(t.Context(), DefaultPrefix, cfg, nil, http.DefaultClient)
	require.NoError(t, err)
	tokens, err := NewAccessTokens(cfg)
	require.NoError(t, err)

	tok, err := h.GetHostBoundAccessToken("session-1", 42, time.Now().Add(time.Hour), "mcp.example.com")
	require.NoError(t, err)
	id, version, err := tokens.GetSessionAndVersionFromAccessToken(tok, "mcp.example.com")
	require.NoError(t, err)
	assert.Equal(t, "session-1", id)
	assert.Equal(t, uint64(42), version)
}

func TestAccessTokenHost(t *testing.T) {
	srv := newTokenTestHandler(t)
	expires := time.Now().Add(time.Hour)

	bound, err := srv.GetHostBoundAccessToken("session-1", 0, expires, "MCP.example.com:443")
	require.NoError(t, err)
	crossHost, err := AccessTokens{cipher: srv.cipher}.GetCrossHostAccessToken("session-1", expires)
	require.NoError(t, err)
	unbound, err := opaquetoken.Seal(opaquetoken.TypeAccess, "session-1", expires, "", srv.cipher, 0)
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		token    string
		host     string
		accepted bool
	}{
		{name: "bound on its host", token: bound, host: "mcp.example.com", accepted: true},
		{name: "bound on its host with the default port", token: bound, host: "mcp.example.com:443", accepted: true},
		{name: "bound on another host", token: bound, host: "other.example.com"},
		{name: "bound on another port", token: bound, host: "mcp.example.com:8443"},
		{name: "cross-host", token: crossHost, host: "other.example.com", accepted: true},
		{name: "unbound", token: unbound, host: "mcp.example.com"},
		{name: "unbound without a host", token: unbound, host: ""},
		{name: "unbound with only the default port", token: unbound, host: ":443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := srv.GetSessionAndVersionFromAccessToken(tc.token, tc.host)
			assert.Equal(t, tc.accepted, err == nil, err)
		})
	}

	for _, host := range []string{"", ":443"} {
		t.Run(fmt.Sprintf("issued for host %q", host), func(t *testing.T) {
			_, err := srv.GetHostBoundAccessToken("session-1", 0, expires, host)
			assert.Error(t, err)
		})
	}
}

func TestRefreshTokenPrefix(t *testing.T) {
	srv := newTokenTestHandler(t)
	expires := time.Now().Add(time.Hour)

	t.Run("prefixed", func(t *testing.T) {
		tok, err := srv.CreateRefreshToken("session-3", "client-a", expires)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(tok, "pom_mrt_"), "got %q", tok)

		code, err := srv.DecryptRefreshToken(tok, "client-a")
		require.NoError(t, err)
		assert.Equal(t, "session-3", code.GetId())
	})

	t.Run("bare", func(t *testing.T) {
		bare, err := opaquetoken.Seal(opaquetoken.TypeRefresh, "session-4", expires, "client-b", srv.cipher, 0)
		require.NoError(t, err)
		require.False(t, strings.HasPrefix(bare, refreshTokenPrefix))

		code, err := srv.DecryptRefreshToken(bare, "client-b")
		require.NoError(t, err)
		assert.Equal(t, "session-4", code.GetId())
	})
}
