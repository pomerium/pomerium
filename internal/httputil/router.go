package httputil

import (
	"net/http"
	"slices"
)

// Chain wraps h with the provided middleware in outer-to-inner order
// (mws[0] runs first, then mws[1], ..., then h).
func Chain(h http.Handler, mws ...func(http.Handler) http.Handler) http.Handler {
	for _, mw := range slices.Backward(mws) {
		h = mw(h)
	}
	return h
}

// RedirectWithQuery returns a handler that redirects requests to target while
// preserving any incoming query string. Target should not contain a query
// string.
func RedirectWithQuery(target string, code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		location := target
		if r.URL.RawQuery != "" {
			location += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, location, code)
	})
}

// WithNotFoundHandler wraps mux so that unmatched paths invoke notFound instead
// of the default 404 response, while preserving 405 Method Not Allowed and
// matched route handlers.
func WithNotFoundHandler(mux *http.ServeMux, notFound http.Handler) http.Handler {
	return &notFoundMux{mux: mux, notFound: notFound}
}

type notFoundMux struct {
	mux      *http.ServeMux
	notFound http.Handler
}

// Handler delegates route lookup to the underlying ServeMux so middleware such
// as trace.NewHTTPMiddleware can inspect the matched route pattern.
func (m *notFoundMux) Handler(r *http.Request) (http.Handler, string) {
	return m.mux.Handler(r)
}

func (m *notFoundMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h, pattern := m.mux.Handler(r)
	if pattern != "" {
		// Dispatch through ServeMux rather than h directly so ServeMux
		// populates r.Pattern and any path values on the request.
		m.mux.ServeHTTP(w, r)
		return
	}
	probe := &statusProbe{header: make(http.Header)}
	h.ServeHTTP(probe, r)
	if probe.code == http.StatusMethodNotAllowed {
		h.ServeHTTP(w, r)
		return
	}
	m.notFound.ServeHTTP(w, r)
}

type statusProbe struct {
	header http.Header
	code   int
}

func (p *statusProbe) Header() http.Header { return p.header }

func (p *statusProbe) WriteHeader(code int) {
	if p.code == 0 {
		p.code = code
	}
}

func (p *statusProbe) Write(b []byte) (int, error) {
	if p.code == 0 {
		p.code = http.StatusOK
	}
	return len(b), nil
}
