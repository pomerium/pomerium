package coverage

import (
	"html"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/internal/testutil/spectest"
)

var (
	shown     = regexp.MustCompile(`(?s)<div class="t">(.*?)</div>`)
	tag       = regexp.MustCompile(`<[^>]*>`)
	emptyLink = regexp.MustCompile(`<a href="[^"]*"></a>`)
	link      = regexp.MustCompile(`href="(\w+)\.html#([^"]+)"`)
)

// TestSite checks that the pages of s show all of the text of the documents, with a
// note on each requirement and its words marked, and that their links lead somewhere.
func TestSite(t *testing.T, s Site) {
	t.Helper()

	pages, err := s.pages()
	require.NoError(t, err)
	declared, err := spectest.Declared(os.DirFS(s.Dir))
	require.NoError(t, err)
	rendered := make(map[string]string)
	for _, p := range pages {
		var b strings.Builder
		require.NoError(t, pageTemplate.Execute(&b, p))
		rendered[p.Name] = b.String()
	}

	for _, d := range s.Documents {
		t.Run(pageName(d), func(t *testing.T) {
			t.Parallel()

			original, markdown, err := s.readText(d)
			require.NoError(t, err)
			page := rendered[pageName(d)]
			var text strings.Builder
			for _, m := range shown.FindAllStringSubmatch(page, -1) {
				text.WriteString(html.UnescapeString(tag.ReplaceAllString(m[1], "")) + "\n")
			}
			assert.Equal(t, strings.Fields(original), strings.Fields(text.String()))
			for _, m := range link.FindAllStringSubmatch(page, -1) {
				assert.Contains(t, rendered[m[1]], ` id="`+m[2]+`"`)
			}
			assert.NotRegexp(t, emptyLink, page)

			breaks := pageBreak.FindAllStringIndex(original, -1)
			located := locate(original, headings(original, markdown), d, declared)
			for _, r := range d.Requirements {
				assert.Equal(t, 1, strings.Count(page, ` id="`+r.Name()+`"`), r.Name())
				var marked strings.Builder
				for _, l := range lines(original, breaks, located[r]) {
					marked.WriteString(wordsOf(original, l.start, l.end).text)
				}
				assert.Contains(t, marked.String(), onlyWords(declared[r.Name()].Text), r.Name())
			}
		})
	}
}
