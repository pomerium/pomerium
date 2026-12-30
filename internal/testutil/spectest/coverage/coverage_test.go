package coverage

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/internal/testutil/spectest"
	"github.com/pomerium/pomerium/internal/testutil/spectest/coverage/testdata/spec/guide"
	"github.com/pomerium/pomerium/internal/testutil/spectest/coverage/testdata/spec/rfc1"
)

var site = Site{
	Documents: []spectest.Document{rfc1.Document, guide.Document},
	Package:   "github.com/pomerium/pomerium/internal/testutil/spectest/coverage/testdata/spec",
	Dir:       "testdata/spec",
	Tests:     "testdata",
	Why: func(r spectest.Requirement) string {
		return map[spectest.Requirement]string{guide.ClientsPatient: "For clients."}[r]
	},
	Original: func(r spectest.Requirement) spectest.Requirement {
		return map[spectest.Requirement]spectest.Requirement{guide.ClientsGetAnswer: rfc1.ServerAnswer}[r]
	},
	Refers: func(r spectest.Requirement) (spectest.Reference, bool) {
		reference, ok := map[spectest.Requirement]spectest.Reference{
			guide.ServersFollow: {Document: rfc1.Document},
			guide.ErrorsFollow:  {Document: rfc1.Document, Sections: []string{"1.1"}},
		}[r]
		return reference, ok
	},
}

func TestSiteOfTestdata(t *testing.T) {
	t.Parallel()
	TestSite(t, site)
}

func TestStatuses(t *testing.T) {
	t.Parallel()

	pages, err := site.pages()
	require.NoError(t, err)
	statuses := make(map[string]status)
	for _, p := range pages {
		for _, s := range p.Sections {
			for _, n := range s.Rules {
				statuses[n.Name] = n.Status
			}
		}
	}
	assert.Equal(t, map[string]status{
		"rfc1.ServerAnswer":      covered,
		"rfc1.ServerNot":         partial,
		"rfc1.ErrorCode":         deviates,
		"rfc1.ErrorMessage":      untested,
		"guide.ServersFollow":    outOfScope,
		"guide.ErrorsFollow":     outOfScope,
		"guide.ClientsGetAnswer": outOfScope,
		"guide.ClientsPatient":   outOfScope,
	}, statuses)
}

func TestHandler(t *testing.T) {
	t.Parallel()

	var opened []string
	handler, err := site.handler(func(source string) error {
		opened = append(opened, source)
		return nil
	})
	require.NoError(t, err)
	send := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	get := func(url string) *httptest.ResponseRecorder {
		return send(httptest.NewRequest(http.MethodGet, url, nil))
	}
	open := func(source, origin string) int {
		r := httptest.NewRequest(http.MethodPost, "http://localhost:8414/open", strings.NewReader(url.Values{"source": {source}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		return send(r).Code
	}
	source, err := filepath.Abs("testdata/server_test.go:11")
	require.NoError(t, err)

	assert.Equal(t, "/rfc1.html", get("http://localhost:8414/").Header().Get("Location"))
	page := get("http://localhost:8414/rfc1.html")
	assert.Equal(t, http.StatusOK, page.Code)
	assert.Contains(t, page.Body.String(), "<title>rfc1 coverage</title>")
	assert.Contains(t, page.Body.String(), `<a href="vscode://file`+source+`">`)
	assert.Contains(t, page.Body.String(), `<a href="https://linear.app/pomerium/issue/ENG-1">ENG-1</a> it waits for an hour`)
	assert.Contains(t, page.Body.String(), `<em>no ticket</em> it has none`)
	page = get("http://localhost:8414/guide.html")
	assert.Contains(t, page.Body.String(), `all of <a href="rfc1.html">RFC 1: Answers</a>`)
	assert.Contains(t, page.Body.String(), `<a href="rfc1.html#section-1.1">1.1. Errors</a> of <a href="rfc1.html">`)
	assert.Equal(t, http.StatusNotFound, get("http://localhost:8414/other.html").Code)
	assert.Equal(t, http.StatusNotFound, get("http://other.example:8414/rfc1.html").Code)

	assert.Equal(t, http.StatusOK, open(source, "http://localhost:8414"))
	assert.Equal(t, http.StatusForbidden, open(source, "https://other.example"))
	assert.Equal(t, http.StatusBadRequest, open("/etc/hosts", "http://localhost:8414"))
	assert.Equal(t, http.StatusBadRequest, open(filepath.Dir(source)+"/../page.go", "http://localhost:8414"))
	assert.Equal(t, http.StatusBadRequest, open("--help", "http://localhost:8414"))
	assert.Equal(t, []string{source}, opened)
}
