package httputil_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/internal/httputil"
)

func TestChain(t *testing.T) {
	t.Parallel()

	var order []string
	mw := func(name string) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, "before:"+name)
				next.ServeHTTP(w, r)
				order = append(order, "after:"+name)
			})
		}
	}

	h := httputil.Chain(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			order = append(order, "handler")
			w.WriteHeader(http.StatusOK)
		}),
		mw("first"),
		mw("second"),
	)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, []string{
		"before:first",
		"before:second",
		"handler",
		"after:second",
		"after:first",
	}, order)
}

func TestRedirectWithQuery(t *testing.T) {
	t.Parallel()

	h := httputil.RedirectWithQuery("/.pomerium/", http.StatusMovedPermanently)

	cases := []struct {
		target   string
		location string
	}{
		{"/.pomerium?a=1", "/.pomerium/?a=1"},
		{"/.pomerium?b=2&c=3", "/.pomerium/?b=2&c=3"},
		{"/.pomerium", "/.pomerium/"},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.target, nil))
		assert.Equal(t, http.StatusMovedPermanently, w.Code)
		assert.Equal(t, tc.location, w.Header().Get("Location"))
	}
}

func TestWithNotFoundHandler(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Pattern", r.Pattern)
		w.Header().Set("X-ID", r.PathValue("id"))
		w.WriteHeader(http.StatusOK)
	})
	notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "custom not found", http.StatusNotFound)
	})

	h := httputil.WithNotFoundHandler(mux, notFound)

	t.Run("matched route", func(t *testing.T) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/items/42", nil))
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "GET /items/{id}", w.Header().Get("X-Pattern"))
		assert.Equal(t, "42", w.Header().Get("X-ID"))
	})

	t.Run("404 fallback", func(t *testing.T) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/missing", nil))
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Equal(t, "custom not found\n", w.Body.String())
	})

	t.Run("405 preservation", func(t *testing.T) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/items/42", nil))
		assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
		assert.Equal(t, "GET, HEAD", w.Header().Get("Allow"))
	})

	t.Run("Handler delegation", func(t *testing.T) {
		matcher, ok := h.(interface {
			Handler(*http.Request) (http.Handler, string)
		})
		require.True(t, ok)

		_, pattern := matcher.Handler(httptest.NewRequest(http.MethodGet, "/items/42", nil))
		assert.Equal(t, "GET /items/{id}", pattern)

		_, pattern = matcher.Handler(httptest.NewRequest(http.MethodGet, "/missing", nil))
		assert.Empty(t, pattern)
	})
}
