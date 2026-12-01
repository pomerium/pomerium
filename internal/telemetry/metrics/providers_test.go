package metrics

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
	"time"
)

func newEnvoyMetricsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`
# TYPE envoy_server_initialization_time_ms histogram
envoy_server_initialization_time_ms_bucket{le="0.5"} 0
envoy_server_initialization_time_ms_bucket{le="1"} 0
envoy_server_initialization_time_ms_bucket{le="5"} 0
envoy_server_initialization_time_ms_bucket{le="10"} 0
envoy_server_initialization_time_ms_bucket{le="25"} 0
envoy_server_initialization_time_ms_bucket{le="50"} 0
envoy_server_initialization_time_ms_bucket{le="100"} 0
envoy_server_initialization_time_ms_bucket{le="250"} 0
envoy_server_initialization_time_ms_bucket{le="500"} 1
envoy_server_initialization_time_ms_bucket{le="1000"} 1
`))
	}
}

func getMetrics(t *testing.T, envoyURL *url.URL, header http.Header) []byte {
	h, err := PrometheusHandler([]ScrapeEndpoint{{Name: "envoy", URL: *envoyURL, Client: &http.Client{}}}, time.Second*20, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://test.local/metrics", nil)
	if header != nil {
		req.Header = header
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	resp := rec.Result()
	b, _ := io.ReadAll(resp.Body)

	if resp == nil || resp.StatusCode != http.StatusOK {
		t.Errorf("Metrics endpoint failed to respond: %s", b)
	}
	return b
}

func Test_PrometheusHandler(t *testing.T) {
	t.Run("no envoy", func(t *testing.T) {
		b := getMetrics(t, &url.URL{}, nil)

		if m, _ := regexp.Match(`(?m)^# HELP .*`, b); !m {
			t.Errorf("Metrics endpoint did not contain any help messages: %s", b)
		}
	})

	t.Run("with envoy", func(t *testing.T) {
		fakeEnvoyMetricsServer := httptest.NewServer(newEnvoyMetricsHandler())
		envoyURL, _ := url.Parse(fakeEnvoyMetricsServer.URL)
		b := getMetrics(t, envoyURL, nil)

		if m, _ := regexp.Match(`(?m)^go_.*`, b); !m {
			t.Errorf("Metrics endpoint did not contain internal metrics: %s", b)
		}
		if m, _ := regexp.Match(`(?m)^# TYPE envoy_.*`, b); !m {
			t.Errorf("Metrics endpoint did not contain envoy metrics: %s", b)
		}
	})

	t.Run("with envoy, request protobuf format", func(t *testing.T) {
		fakeEnvoyMetricsServer := httptest.NewServer(newEnvoyMetricsHandler())
		envoyURL, _ := url.Parse(fakeEnvoyMetricsServer.URL)
		header := http.Header{}
		header.Set("Accept", "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited")
		b := getMetrics(t, envoyURL, header)

		if m, _ := regexp.Match(`(?m)^go_.*`, b); !m {
			t.Errorf("Metrics endpoint did not contain internal metrics: %s", b)
		}
		if m, _ := regexp.Match(`(?m)^# TYPE envoy_.*`, b); !m {
			t.Errorf("Metrics endpoint did not contain envoy metrics: %s", b)
		}
	})

	t.Run("nil client rejected", func(t *testing.T) {
		_, err := PrometheusHandler([]ScrapeEndpoint{{Name: "envoy", URL: url.URL{}}}, time.Second*20, nil)
		if err == nil {
			t.Fatal("expected error for scrape endpoint with nil http client")
		}
	})

	t.Run("non-2xx scrape endpoint response", func(t *testing.T) {
		failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "upstream failure", http.StatusInternalServerError)
		}))
		defer failing.Close()
		u, err := url.Parse(failing.URL)
		if err != nil {
			t.Fatal(err)
		}
		h, err := PrometheusHandler([]ScrapeEndpoint{{Name: "failing", URL: *u, Client: failing.Client()}}, time.Second*20, nil)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "http://test.local/metrics", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 even when external scrape fails, got %d", resp.StatusCode)
		}
	})
}
