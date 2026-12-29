// Package ui contains the user info dashboard ui.
package ui

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"
	"sync"
	"time"
)

//go:embed index.gohtml
var indexTemplate string

// RenderPage renders the template named page.
func RenderPage(page, title string, data map[string]any) ([]byte, error) {
	if data == nil {
		data = make(map[string]any)
	}
	data["page"] = page

	tpl, err := parseTemplates()
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	err = tpl.ExecuteTemplate(&buf, page, map[string]any{
		"Title": title,
		"Data":  data,
	})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var parseTemplates = sync.OnceValues(func() (*template.Template, error) {
	return template.New("").Funcs(templateFuncs).Parse(indexTemplate)
})

// ServePage serves a page.
func ServePage(w http.ResponseWriter, r *http.Request, page, title string, data map[string]any) error {
	if data == nil {
		data = make(map[string]any)
	}

	bs, err := RenderPage(page, title, data)
	if err != nil {
		return err
	}

	w.Header().Set("Cache-Control", "no-cache, must-revalidate")
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(bs))
	return nil
}
