package health_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pomerium/pomerium/pkg/health"
)

func doRequest(handler http.HandlerFunc, method string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(method, "/", nil))
	return rec
}

func expectHTTPCode(t *testing.T, code int, handlers ...http.HandlerFunc) {
	t.Helper()
	for _, handler := range handlers {
		assert.Equal(t, code, doRequest(handler, http.MethodGet).Code)
		head := doRequest(handler, http.MethodHead)
		assert.Equal(t, code, head.Code)
		assert.Empty(t, head.Body.String())
	}
}

func assertAllProbes(t *testing.T, p *health.HTTPProvider, code int, wantJSON string) {
	t.Helper()
	for _, probe := range []http.HandlerFunc{p.StartupProbe, p.ReadyProbe, p.LivenessProbe} {
		rec := doRequest(probe, http.MethodGet)
		assert.Equal(t, code, rec.Code)
		assert.JSONEq(t, wantJSON, rec.Body.String())

		head := doRequest(probe, http.MethodHead)
		assert.Equal(t, code, head.Code)
		assert.Empty(t, head.Body.String())
	}
}

func TestHTTPStatus(t *testing.T) {
	t.Parallel()

	mgr := health.NewManager()
	hP := health.NewHTTPProvider(mgr, health.WithExpectedChecks(health.Check("c1"), health.ZeroConnect))

	for _, method := range []string{
		http.MethodConnect, http.MethodDelete, http.MethodOptions,
		http.MethodPatch, http.MethodPost, http.MethodPut, http.MethodTrace,
	} {
		rec := doRequest(hP.Status, method)
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
		assert.Empty(t, rec.Body.String())
	}

	head := doRequest(hP.Status, http.MethodHead)
	assert.Equal(t, http.StatusOK, head.Code)
	assert.Empty(t, head.Body.String())

	mgr.ReportStatus(health.Check("A"), health.StatusRunning)
	mgr.ReportStatus(health.Check("B"), health.StatusTerminating)
	mgr.ReportError(health.Check("C"), fmt.Errorf("some error"))

	expected := `{
  "statuses": {
    "A": {
      "status": "RUNNING"
    },
    "B": {
      "status": "TERMINATING"
    },
    "C": {
      "status": "UNKNOWN",
      "error": "some error"
    }
  },
  "checks": [
    "c1",
    "zero.connect"
  ]
}`

	rec := doRequest(hP.Status, http.MethodGet)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, expected, rec.Body.String())

	emptyRec := doRequest(health.NewHTTPProvider(health.NewManager()).Status, http.MethodGet)
	assert.Equal(t, http.StatusOK, emptyRec.Code)
	assert.JSONEq(t, `{"statuses":{},"checks":null}`, emptyRec.Body.String())
}

func TestHTTP(t *testing.T) {
	t.Parallel()

	mgr := health.NewManager()
	check1, check2, check3 := health.Check("A"), health.Check("B"), health.Check("C")
	hP := health.NewHTTPProvider(mgr, health.WithExpectedChecks(check1, check2, check3))

	// Legacy Provider methods remain safe no-ops without mutating tracker state.
	var prov health.Provider = hP
	hP.ReportOK(check1)
	prov.ReportStatus(check1, health.StatusRunning)
	prov.ReportError(check1, errors.New("ignored"))
	assert.Empty(t, mgr.GetRecords())

	expectHTTPCode(t, http.StatusServiceUnavailable, hP.StartupProbe, hP.ReadyProbe, hP.LivenessProbe)

	mgr.ReportStatus(check1, health.StatusRunning)
	mgr.ReportStatus(check2, health.StatusRunning)
	expectHTTPCode(t, http.StatusServiceUnavailable, hP.StartupProbe, hP.ReadyProbe, hP.LivenessProbe)

	mgr.ReportStatus(check3, health.StatusRunning)
	expectHTTPCode(t, http.StatusOK, hP.StartupProbe, hP.ReadyProbe, hP.LivenessProbe)

	mgr.ReportError(check2, errors.New("err2"))
	expectHTTPCode(t, http.StatusOK, hP.StartupProbe)
	expectHTTPCode(t, http.StatusServiceUnavailable, hP.ReadyProbe, hP.LivenessProbe)

	mgr.ReportStatus(check2, health.StatusRunning)
	expectHTTPCode(t, http.StatusOK, hP.StartupProbe, hP.ReadyProbe, hP.LivenessProbe)

	mgr.ReportStatus(check1, health.StatusTerminating)
	expectHTTPCode(t, http.StatusOK, hP.StartupProbe, hP.LivenessProbe)
	expectHTTPCode(t, http.StatusServiceUnavailable, hP.ReadyProbe)

	mgr.ReportStatus(check2, health.StatusTerminating)
	mgr.ReportStatus(check3, health.StatusTerminating)
	expectHTTPCode(t, http.StatusOK, hP.StartupProbe, hP.LivenessProbe)
	expectHTTPCode(t, http.StatusServiceUnavailable, hP.ReadyProbe)

	mgr.ReportError(check3, errors.New("err3"))
	expectHTTPCode(t, http.StatusOK, hP.StartupProbe)
	expectHTTPCode(t, http.StatusServiceUnavailable, hP.ReadyProbe, hP.LivenessProbe)

	rec := doRequest(hP.StartupProbe, http.MethodPost)
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Equal(t, http.StatusText(http.StatusMethodNotAllowed)+"\n", rec.Body.String())
}

func TestHTTPProbeExclusionsAndEmptySet(t *testing.T) {
	t.Parallel()

	excluded := []health.Check{
		health.ZeroBootstrapConfigSave,
		health.ZeroConnect,
		health.ZeroRoutesReachable,
	}

	p := health.NewHTTPProvider(health.NewManager(), health.WithExpectedChecks(append([]health.Check{"db"}, excluded...)...))
	assertAllProbes(t, p, http.StatusServiceUnavailable,
		`{"db":{"status":"UNAVAILABLE","error":"expected ':db' to have been reported on, but was not"}}`)

	statusRec := doRequest(p.Status, http.MethodGet)
	assert.Equal(t, http.StatusOK, statusRec.Code)
	assert.JSONEq(t, `{"statuses":{},"checks":["db","routes.reachable","zero.bootstrap-config.save","zero.connect"]}`, statusRec.Body.String())

	mgr := health.NewManager()
	mgr.ReportError(health.ZeroConnect, errors.New("ignored"))
	assertAllProbes(t, health.NewHTTPProvider(mgr, health.WithExpectedChecks(excluded...)), http.StatusOK, `{}`)
	assertAllProbes(t, health.NewHTTPProvider(health.NewManager()), http.StatusOK, `{}`)
}
