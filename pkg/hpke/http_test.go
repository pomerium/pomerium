package hpke_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/hpke"
	hpke_handlers "github.com/pomerium/pomerium/pkg/hpke/handlers"
)

func TestFetchPublicKeyFromJWKS(t *testing.T) {
	t.Parallel()

	ctx, clearTimeout := context.WithTimeout(t.Context(), time.Second*10)
	t.Cleanup(clearTimeout)

	hpkePrivateKey, err := hpke.GeneratePrivateKey()
	require.NoError(t, err)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hpke_handlers.HPKEPublicKeyHandler(hpkePrivateKey.PublicKey()).ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	publicKey, err := hpke.FetchPublicKey(ctx, http.DefaultClient, srv.URL)
	assert.NoError(t, err)
	assert.Equal(t, hpkePrivateKey.PublicKey().String(), publicKey.String())
}

func TestKeyFetcherCache(t *testing.T) {
	t.Parallel()

	hpkePrivateKey, err := hpke.GeneratePrivateKey()
	require.NoError(t, err)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		hpke_handlers.HPKEPublicKeyHandler(hpkePrivateKey.PublicKey()).ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	kf := hpke.NewKeyFetcher(srv.URL, srv.Client().Transport)
	k1, err := kf.FetchPublicKey(t.Context())
	require.NoError(t, err)
	assert.Equal(t, hpkePrivateKey.PublicKey().String(), k1.String())
	assert.Equal(t, int32(1), hits.Load())

	k2, err := kf.FetchPublicKey(t.Context())
	require.NoError(t, err)
	assert.Equal(t, k1.String(), k2.String())
	assert.Equal(t, int32(1), hits.Load(), "second fetch within max-age should use cache")
}
