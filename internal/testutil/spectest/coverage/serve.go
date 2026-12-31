package coverage

import (
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pomerium/pomerium/internal/testutil/spectest"
)

// Serve serves the pages at a port of localhost. The integrated browser of VS Code does not
// follow vscode:// links, so the pages ask the server to open a file.
func (s Site) Serve(port int) error {
	handler, err := s.handler(func(source string) error {
		return exec.Command("code", "--goto", source).Run()
	})
	if err != nil {
		return err
	}
	address := fmt.Sprintf("localhost:%d", port)
	fmt.Printf("http://%s/\n", address)
	server := &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: time.Minute}
	return server.ListenAndServe()
}

func (s Site) handler(open func(source string) error) (http.Handler, error) {
	var err error
	if s.Dir, err = filepath.Abs(s.Dir); err != nil {
		return nil, err
	}
	if s.Tests, err = filepath.Abs(s.Tests); err != nil {
		return nil, err
	}

	// patterns with a host, so that other sites cannot use a name that resolves to it
	mux := http.NewServeMux()
	mux.Handle("GET localhost/{$}", http.RedirectHandler("/"+pageName(s.Documents[0])+".html", http.StatusFound))
	mux.HandleFunc("GET localhost/{page}", func(w http.ResponseWriter, r *http.Request) {
		i := slices.IndexFunc(s.Documents, func(d spectest.Document) bool { return pageName(d)+".html" == r.PathValue("page") })
		if i < 0 {
			http.NotFound(w, r)
			return
		}
		pages, err := s.pages()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = pageTemplate.Execute(w, pages[i])
	})
	mux.HandleFunc("POST localhost/open", func(w http.ResponseWriter, r *http.Request) {
		source := filepath.Clean(r.FormValue("source"))
		if !strings.HasPrefix(source, s.Tests+string(filepath.Separator)) {
			http.Error(w, "not a source file of the documents", http.StatusBadRequest)
			return
		}
		if err := open(source); err != nil {
			http.Error(w, "code --goto "+source+": "+err.Error(), http.StatusInternalServerError)
		}
	})
	return http.NewCrossOriginProtection().Handler(mux), nil
}
