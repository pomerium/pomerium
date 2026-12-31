// Package ui contains the user info dashboard ui.
package ui

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"
	"time"
)

//go:embed index.gohtml
var indexTemplate string

var templates = template.Must(template.New("").Funcs(templateFuncs).Parse(indexTemplate))

type pageContext struct {
	Page  string
	Title string
	Data  map[string]any
	Body  template.HTML
}

// RenderPage renders the template named page.
func RenderPage(page, title string, data map[string]any) ([]byte, error) {
	ctx := pageContext{
		Page:  page,
		Title: title,
		Data:  data,
	}

	var body bytes.Buffer
	if err := templates.ExecuteTemplate(&body, page, ctx); err != nil {
		return nil, err
	}
	ctx.Body = template.HTML(body.String()) //nolint:gosec

	var out bytes.Buffer
	if err := templates.ExecuteTemplate(&out, "Layout", ctx); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ServePage serves a page.
func ServePage(w http.ResponseWriter, r *http.Request, page, title string, data map[string]any) error {
	bs, err := RenderPage(page, title, data)
	if err != nil {
		return err
	}

	w.Header().Set("Cache-Control", "no-cache, must-revalidate")
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(bs))
	return nil
}
