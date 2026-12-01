package config

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/netutil"
)

func TestMetricsManager(t *testing.T) {
	ctx := t.Context()
	src := NewStaticSource(New(&Options{
		MetricsAddr: "ADDRESS",
	}))
	mgr := NewMetricsManager(ctx, src)
	srv1 := httptest.NewServer(mgr)
	defer srv1.Close()
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "ERROR", http.StatusInternalServerError)
	}))
	defer srv2.Close()

	getStatusCode := func(addr string) int {
		res, err := http.Get(fmt.Sprintf("%s/metrics", addr))
		require.NoError(t, err)
		return res.StatusCode
	}

	assert.Equal(t, 200, getStatusCode(srv1.URL))
	assert.Equal(t, 500, getStatusCode(srv2.URL))
}

func TestMetricsManagerBasicAuth(t *testing.T) {
	src := NewStaticSource(New(&Options{
		MetricsAddr:      "ADDRESS",
		MetricsBasicAuth: base64.StdEncoding.EncodeToString([]byte("x:y")),
	}))
	mgr := NewMetricsManager(t.Context(), src)
	srv1 := httptest.NewServer(mgr)
	defer srv1.Close()

	res, err := http.Get(fmt.Sprintf("%s/metrics", srv1.URL))
	assert.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/metrics", srv1.URL), nil)
	require.NoError(t, err)
	req.SetBasicAuth("x", "y")
	res, err = http.DefaultClient.Do(req)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
}

func TestMetricsManagerInvalidBasicAuth(t *testing.T) {
	for _, value := range []string{
		"not-base64!!",
		base64.StdEncoding.EncodeToString([]byte("no-colon")),
	} {
		t.Run(value, func(t *testing.T) {
			cfg := New(&Options{
				MetricsAddr:      "ADDRESS",
				MetricsBasicAuth: base64.StdEncoding.EncodeToString([]byte("x:y")),
			})
			mgr := NewMetricsManager(t.Context(), NewStaticSource(cfg))
			cfg.Options.MetricsBasicAuth = value
			mgr.OnConfigChange(t.Context(), cfg)

			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			req.SetBasicAuth("x", "y")
			res := httptest.NewRecorder()
			mgr.ServeHTTP(res, req)
			assert.Equal(t, http.StatusNotFound, res.Code)
			assert.NotContains(t, res.Body.String(), "pomerium_")
		})
	}
}

func TestMetricsManagerEnvoyBasicAuth(t *testing.T) {
	// Ensure HTTP_PROXY does not intercept local Envoy admin traffic.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")

	var calls atomic.Int32
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assert.Equal(t, "/stats/prometheus", r.URL.Path)
		assert.Empty(t, r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, "# TYPE envoy_auth_test gauge\nenvoy_auth_test 42\n")
	}))
	defer admin.Close()

	cfg := New(&Options{
		MetricsAddr:      "ADDRESS",
		MetricsBasicAuth: base64.StdEncoding.EncodeToString([]byte("x:y")),
	})
	cfg.EnvoyAdminInternalAddress = *netutil.NewInternalAddressForTCP(
		netip.MustParseAddrPort(strings.TrimPrefix(admin.URL, "http://")),
	)
	mgr := NewMetricsManager(t.Context(), NewStaticSource(cfg))
	t.Cleanup(func() {
		mgr.mu.RLock()
		defer mgr.mu.RUnlock()
		if mgr.envoyTransport != nil {
			mgr.envoyTransport.CloseIdleConnections()
		}
	})

	for _, path := range []string{"/metrics", "/metrics/envoy"} {
		for _, auth := range []struct{ name, user, password string }{
			{name: "missing"},
			{name: "wrong", user: "x", password: "wrong"},
			{name: "valid", user: "x", password: "y"},
		} {
			t.Run(path+"/"+auth.name, func(t *testing.T) {
				before := calls.Load()
				req := httptest.NewRequest(http.MethodGet, path, nil)
				if auth.name != "missing" {
					req.SetBasicAuth(auth.user, auth.password)
				}
				res := httptest.NewRecorder()
				mgr.ServeHTTP(res, req)
				if auth.name == "valid" {
					assert.Equal(t, http.StatusOK, res.Code)
					assert.Contains(t, res.Body.String(), "envoy_auth_test 42")
					assert.Equal(t, before+1, calls.Load())
				} else {
					assert.Equal(t, http.StatusUnauthorized, res.Code)
					assert.NotEmpty(t, res.Header().Get("WWW-Authenticate"))
					assert.NotContains(t, res.Body.String(), "envoy_auth_test")
					assert.Equal(t, before, calls.Load())
				}
			})
		}
	}

	// An invalid dynamic update must close both paths before allocating transports.
	cfg.Options.MetricsBasicAuth = "not-base64!!"
	mgr.OnConfigChange(t.Context(), cfg)
	mgr.mu.RLock()
	assert.Nil(t, mgr.envoyTransport)
	assert.Nil(t, mgr.defaultTransport)
	mgr.mu.RUnlock()
	for _, path := range []string{"/metrics", "/metrics/envoy"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.SetBasicAuth("x", "y")
		res := httptest.NewRecorder()
		mgr.ServeHTTP(res, req)
		assert.Equal(t, http.StatusNotFound, res.Code)
	}
}

func TestMetricsManagerExtraLabelsReload(t *testing.T) {
	cfg := New(&Options{
		MetricsAddr:    "ADDRESS",
		InstallationID: "test-install-id",
		RuntimeFlags:   RuntimeFlags{RuntimeFlagAddExtraMetricsLabels: false},
	})
	mgr := NewMetricsManager(t.Context(), NewStaticSource(cfg))

	scrape := func() string {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		res := httptest.NewRecorder()
		mgr.ServeHTTP(res, req)
		require.Equal(t, http.StatusOK, res.Code)
		return res.Body.String()
	}

	assert.NotContains(t, scrape(), `installation_id="test-install-id"`)

	cfg.Options.RuntimeFlags[RuntimeFlagAddExtraMetricsLabels] = true
	mgr.OnConfigChange(t.Context(), cfg)
	body := scrape()
	assert.Contains(t, body, `installation_id="test-install-id"`)
	assert.Contains(t, body, `hostname=`)

	cfg.Options.RuntimeFlags[RuntimeFlagAddExtraMetricsLabels] = false
	mgr.OnConfigChange(t.Context(), cfg)
	assert.NotContains(t, scrape(), `installation_id="test-install-id"`)
}
