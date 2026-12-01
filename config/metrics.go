package config

import (
	"context"
	"net"
	"net/http"
	stdhttputil "net/http/httputil"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/middleware"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/internal/telemetry/metrics"
	"github.com/pomerium/pomerium/pkg/endpoints"
	metrics_const "github.com/pomerium/pomerium/pkg/metrics"
)

const (
	// defaultMetricsTimeout sets max time to collect and send aggregate pomerium metrics
	defaultMetricsTimeout = time.Second * 30
)

// A MetricsManager manages metrics for a given configuration.
type MetricsManager struct {
	mu                    sync.RWMutex
	installationID        string
	serviceName           string
	addr                  string
	basicAuth             string
	addExtraMetricsLabels bool
	envoyAddress          string
	envoyTransport        *http.Transport
	defaultTransport      *http.Transport
	handler               http.Handler
	endpoints             []MetricsScrapeEndpoint
}

// NewMetricsManager creates a new MetricsManager.
func NewMetricsManager(ctx context.Context, src Source) *MetricsManager {
	ctx = log.WithContext(ctx, func(c zerolog.Context) zerolog.Context {
		return c.Str("service", "metrics_manager")
	})
	mgr := &MetricsManager{}
	metrics.RegisterInfoMetrics()
	src.OnConfigChange(ctx, mgr.OnConfigChange)
	mgr.OnConfigChange(ctx, src.GetConfig())
	return mgr
}

// OnConfigChange updates the metrics manager when configuration is changed.
func (mgr *MetricsManager) OnConfigChange(ctx context.Context, cfg *Config) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	mgr.updateInfo(ctx, cfg)
	mgr.updateServer(ctx, cfg)
}

func (mgr *MetricsManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mgr.mu.RLock()
	defer mgr.mu.RUnlock()

	if mgr.handler == nil {
		http.NotFound(w, r)
		return
	}
	mgr.handler.ServeHTTP(w, r)
}

func (mgr *MetricsManager) updateInfo(ctx context.Context, cfg *Config) {
	serviceName := telemetry.ServiceName(cfg.Options.Services)
	if serviceName == mgr.serviceName {
		return
	}

	hostname, err := os.Hostname()
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("telemetry/metrics: failed to get OS hostname")
		hostname = "__unknown__"
	}

	metrics.SetBuildInfo(serviceName, hostname, cfg.EnvoyVersion)
	mgr.serviceName = serviceName
}

func (mgr *MetricsManager) updateServer(ctx context.Context, cfg *Config) {
	if mgr.configUnchanged(cfg) {
		return
	}

	mgr.addr = cfg.Options.MetricsAddr
	mgr.basicAuth = cfg.Options.MetricsBasicAuth
	mgr.installationID = cfg.Options.InstallationID
	mgr.addExtraMetricsLabels = cfg.Options.IsRuntimeFlagSet(RuntimeFlagAddExtraMetricsLabels)
	mgr.handler = nil
	if mgr.envoyTransport != nil {
		mgr.envoyTransport.CloseIdleConnections()
		mgr.envoyTransport = nil
	}
	if mgr.defaultTransport != nil {
		mgr.defaultTransport.CloseIdleConnections()
		mgr.defaultTransport = nil
	}
	mgr.envoyAddress = cfg.EnvoyAdminInternalAddress.String()
	mgr.endpoints = slices.Clone(cfg.MetricsScrapeEndpoints)

	if mgr.addr == "" {
		return
	}

	var authMiddleware func(http.Handler) http.Handler
	if username, password, ok := cfg.Options.GetMetricsBasicAuth(); ok {
		authMiddleware = middleware.RequireBasicAuth(username, password)
	} else if cfg.Options.MetricsBasicAuth != "" {
		log.Ctx(ctx).Error().Msg("metrics: invalid metrics_basic_auth; refusing to serve metrics")
		return
	}

	var labels map[string]string
	if mgr.addExtraMetricsLabels {
		labels = getCommonLabels(mgr.installationID)
	}

	scrapeEndpoints := slices.Clone(mgr.endpoints)
	var envoyHandler http.Handler
	if cfg.EnvoyAdminInternalAddress.URL.Scheme != "" {
		address := cfg.EnvoyAdminInternalAddress
		mgr.envoyTransport = httputil.NewTransport(func(t *http.Transport) {
			// Local Envoy admin must not be routed through HTTP(S)_PROXY.
			t.Proxy = nil
			t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return address.Dial(ctx)
			}
			t.IdleConnTimeout = defaultMetricsTimeout
		})
		target := url.URL{Scheme: "http", Host: "envoy-admin", Path: "/stats/prometheus"}
		scrapeEndpoints = append(scrapeEndpoints, MetricsScrapeEndpoint{
			Name: "envoy", URL: target, Client: &http.Client{Transport: mgr.envoyTransport},
		})
		proxy := &stdhttputil.ReverseProxy{
			Transport: mgr.envoyTransport,
			Rewrite: func(r *stdhttputil.ProxyRequest) {
				r.Out.URL = new(target)
				r.Out.URL.RawQuery = r.In.URL.RawQuery
				r.Out.Host = target.Host
				r.Out.Header.Del("Authorization")
			},
		}
		envoyHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), defaultMetricsTimeout)
			defer cancel()
			proxy.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	handler, err := metrics.PrometheusHandler(mgr.toInternalEndpoints(scrapeEndpoints), defaultMetricsTimeout, labels)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("metrics: failed to create prometheus handler")
		return
	}
	mux := http.NewServeMux()
	mux.Handle(endpoints.PathMetrics, handler)
	if envoyHandler != nil {
		mux.Handle("GET "+endpoints.PathMetricsEnvoy, envoyHandler)
	}
	handler = mux

	if authMiddleware != nil {
		handler = authMiddleware(handler)
	}

	mgr.handler = handler
}

func (mgr *MetricsManager) configUnchanged(cfg *Config) bool {
	return cfg.Options.MetricsAddr == mgr.addr &&
		cfg.EnvoyAdminInternalAddress.String() == mgr.envoyAddress &&
		cfg.Options.MetricsBasicAuth == mgr.basicAuth &&
		cfg.Options.InstallationID == mgr.installationID &&
		cfg.Options.IsRuntimeFlagSet(RuntimeFlagAddExtraMetricsLabels) == mgr.addExtraMetricsLabels &&
		reflect.DeepEqual(mgr.endpoints, cfg.MetricsScrapeEndpoints)
}

func (mgr *MetricsManager) toInternalEndpoints(src []MetricsScrapeEndpoint) []metrics.ScrapeEndpoint {
	dst := make([]metrics.ScrapeEndpoint, 0, len(src))
	var defaultClient *http.Client
	for _, e := range src {
		if e.Client == nil {
			if defaultClient == nil {
				mgr.defaultTransport = httputil.NewTransport(func(t *http.Transport) {
					t.IdleConnTimeout = defaultMetricsTimeout
				})
				defaultClient = &http.Client{Transport: mgr.defaultTransport}
			}
			e.Client = defaultClient
		}
		dst = append(dst, metrics.ScrapeEndpoint(e))
	}
	return dst
}

func getCommonLabels(installationID string) map[string]string {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "__none__"
	}
	m := map[string]string{
		metrics_const.HostnameLabel: hostname,
	}
	if installationID != "" {
		m[metrics_const.InstallationIDLabel] = installationID
	}
	return m
}
