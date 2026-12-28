package sink

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

func httpSinkWithSnapshot(snap healthv2.Snapshot) *HTTP {
	h := NewHTTP()
	h.Notify(snap)
	return h
}

func serve(h http.HandlerFunc, method string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(method, "/", nil))
	return rec
}

func okCond(details ...string) httpCondition {
	c := condOK(details...)
	return httpCondition{OK: true, Details: c.Info.Details}
}

func failCond(reason string, details ...string) httpCondition {
	c := condOK(details...)
	return httpCondition{Reason: reason, Details: c.Info.Details}
}

func TestHTTPProbes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		snap    healthv2.Snapshot
		startup int
		ready   int
		live    int
	}{
		{
			name:    "empty",
			snap:    healthv2.Snapshot{},
			startup: http.StatusServiceUnavailable,
			ready:   http.StatusServiceUnavailable,
			live:    http.StatusServiceUnavailable,
		},
		{
			name: "healthy",
			snap: healthv2.Snapshot{Results: []healthv2.EvalStatus{
				{Service: healthv2.ServiceProxy, Component: "a", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
				{Service: healthv2.ServiceProxy, Component: "b", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
				{Service: healthv2.ServiceControlPlane, Component: "envoy", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
			}},
			startup: http.StatusOK,
			ready:   http.StatusOK,
			live:    http.StatusOK,
		},
		{
			name: "initializing",
			snap: healthv2.Snapshot{Results: []healthv2.EvalStatus{
				{Service: healthv2.ServiceProxy, Component: "a", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
				{Service: healthv2.ServiceProxy, Component: "b", Initialized: condFail("loading"), Ready: condFail("loading"), Healthy: condOK()},
				{Service: healthv2.ServiceControlPlane, Component: "envoy", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
			}},
			startup: http.StatusServiceUnavailable,
			ready:   http.StatusServiceUnavailable,
			live:    http.StatusOK,
		},
		{
			name: "not ready",
			snap: healthv2.Snapshot{Results: []healthv2.EvalStatus{
				{Service: healthv2.ServiceProxy, Component: "a", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
				{Service: healthv2.ServiceProxy, Component: "b", Initialized: condOK(), Ready: condFail("syncing"), Healthy: condOK()},
				{Service: healthv2.ServiceProxy, Component: "c", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
				{Service: healthv2.ServiceControlPlane, Component: "envoy", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
			}},
			startup: http.StatusOK,
			ready:   http.StatusServiceUnavailable,
			live:    http.StatusOK,
		},
		{
			name: "unhealthy",
			snap: healthv2.Snapshot{Results: []healthv2.EvalStatus{
				{Service: healthv2.ServiceProxy, Component: "a", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
				{Service: healthv2.ServiceProxy, Component: "b", Initialized: condOK(), Ready: condOK(), Healthy: condFail("boom")},
				{Service: healthv2.ServiceProxy, Component: "c", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
				{Service: healthv2.ServiceControlPlane, Component: "envoy", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
			}},
			startup: http.StatusOK,
			ready:   http.StatusOK,
			live:    http.StatusServiceUnavailable,
		},
	} {
		sink := httpSinkWithSnapshot(tc.snap)
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			assert.Equal(t, tc.startup, serve(sink.StartupProbe, method).Code, tc.name+" startup "+method)
			assert.Equal(t, tc.ready, serve(sink.ReadyProbe, method).Code, tc.name+" ready "+method)
			assert.Equal(t, tc.live, serve(sink.LivenessProbe, method).Code, tc.name+" live "+method)
		}
	}
}

func TestHTTPStatus(t *testing.T) {
	t.Parallel()

	sink := httpSinkWithSnapshot(healthv2.Snapshot{Results: []healthv2.EvalStatus{
		{Service: healthv2.ServiceProxy, Component: "d", Initialized: condFail("loading"), Ready: condFail("loading"), Healthy: condOK()},
		{Service: healthv2.ServiceProxy, Component: "c", Initialized: condOK(), Ready: condOK(), Healthy: condFail("some error")},
		{Service: healthv2.ServiceProxy, Component: "b", Initialized: condOK(), Ready: condFail("syncing"), Healthy: condOK()},
		{Service: healthv2.ServiceProxy, Component: "a", Initialized: condOK(), Ready: condOK(), Healthy: condOK()},
	}})
	rec := serve(sink.Status, http.MethodGet)
	require.Equal(t, http.StatusOK, rec.Code)

	var got httpStatusPayload
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, httpStatusPayload{
		Checks: []string{"Proxy/a", "Proxy/b", "Proxy/c", "Proxy/d"},
		Statuses: map[string]httpEntry{
			"Proxy/a": {Status: "OK", Initialized: okCond(), Ready: okCond(), Healthy: okCond()},
			"Proxy/b": {Status: "NOT_READY", Initialized: okCond(), Ready: failCond("syncing"), Healthy: okCond()},
			"Proxy/c": {Status: "UNHEALTHY", Initialized: okCond(), Ready: okCond(), Healthy: failCond("some error")},
			"Proxy/d": {Status: "STARTING", Initialized: failCond("loading"), Ready: failCond("loading"), Healthy: okCond()},
		},
	}, got)
}

func TestHTTPMethodNotAllowed(t *testing.T) {
	t.Parallel()

	sink := NewHTTP()
	for _, method := range []string{
		http.MethodConnect,
		http.MethodDelete,
		http.MethodOptions,
		http.MethodPatch,
		http.MethodPost,
		http.MethodPut,
		http.MethodTrace,
	} {
		for _, h := range []http.HandlerFunc{sink.Status, sink.StartupProbe, sink.ReadyProbe, sink.LivenessProbe} {
			assert.Equal(t, http.StatusMethodNotAllowed, serve(h, method).Code, method)
		}
	}
}
