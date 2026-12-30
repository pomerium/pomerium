package coverage

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pomerium/pomerium/internal/testutil/spectest"
	"github.com/pomerium/pomerium/internal/testutil/spectest/heading"
)

// A span is a range of bytes in the text of a document.
type span struct{ start, end int }

// A head is a heading. It starts a section, which ends at the next one.
type head struct {
	span
	anchor, title string
}

var (
	pageBreak = regexp.MustCompile(`(?m)^.*\[Page \d+\]\s*\n\f\n.*\n`)
	// the ends of pages, the targets of links, and the marks of list items
	notWords = regexp.MustCompile(pageBreak.String() + `|(?m)\](?:\([^)]*\)|\[[^\]]*\])|^[ >]*(?:o|\d+\.) `)
)

func headings(text string, markdown bool) []head {
	expression := heading.RFC
	if markdown {
		expression = heading.Markdown
	}
	var all []head
	anchors := make(heading.Anchors)
	for _, m := range expression.FindAllStringSubmatchIndex(text, -1) {
		title := text[m[2]:m[3]]
		anchor := anchors.Next(title, markdown)
		if !markdown {
			title += ". " + text[m[4]:m[5]]
		}
		all = append(all, head{span{m[0], m[1]}, anchor, title})
	}
	return all
}

// within reports whether one of the ranges has the offset.
func within(ranges [][]int, offset int) bool {
	return slices.ContainsFunc(ranges, func(r []int) bool { return r[0] <= offset && offset < r[1] })
}

// words is the letters and digits of a text, and where they are in it.
type words struct {
	text string
	at   []int
}

func wordsOf(text string, from, to int) words {
	var w words
	var b strings.Builder
	skip := notWords.FindAllStringIndex(text[from:to], -1)
	for i, r := range text[from:to] {
		for len(skip) > 0 && skip[0][1] <= i {
			skip = skip[1:]
		}
		if len(skip) > 0 && skip[0][0] <= i || !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			continue
		}
		b.WriteRune(r)
		for range utf8.RuneLen(r) {
			w.at = append(w.at, from+i)
		}
	}
	w.text = b.String()
	return w
}

func onlyWords(text string) string { return wordsOf(text, 0, len(text)).text }

// find returns where the parts are, one after the other, from offset on.
func (w words) find(parts []string, offset int) []span {
	var spans []span
	for _, part := range parts {
		i := strings.Index(w.text[offset:], part)
		if i < 0 || part == "" {
			return nil
		}
		spans = append(spans, span{w.at[offset+i], w.at[offset+i+len(part)-1] + 1})
		offset += i + len(part)
	}
	return spans
}

// parts returns the ways in which a document may have split the text of a
// requirement: not at all, into the items of a list, or into what introduces the
// list and one item of it.
func parts(text string) [][]string {
	items := strings.Split(text, "•")
	for i := range items {
		items[i] = onlyWords(items[i])
	}
	all := [][]string{{onlyWords(text)}, items}
	for i, r := range text {
		if r == ':' {
			all = append(all, []string{onlyWords(text[:i]), onlyWords(text[i:])})
		}
	}
	return all
}

// locate returns where the text of a document has each requirement, or nothing for
// one that it cannot find.
func locate(text string, sections []head, d spectest.Document, declared map[string]spectest.Declaration) map[spectest.Requirement][]span {
	sections = slices.Insert(slices.Clone(sections), 0, head{anchor: "front"})
	inSection := make([]words, len(sections))
	for i, h := range sections {
		end := len(text)
		if i+1 < len(sections) {
			end = sections[i+1].start
		}
		inSection[i] = wordsOf(text, h.end, end)
	}
	located := make(map[spectest.Requirement][]span)
	var taken []span // by a requirement in the same words
	for _, r := range d.Requirements {
	sections:
		for i, h := range sections {
			if h.anchor != r.Anchor() {
				continue
			}
			w := inSection[i]
			for _, p := range parts(declared[r.Name()].Text) {
				for offset := range w.text {
					spans := w.find(p, offset)
					if spans == nil {
						break
					}
					if last := spans[len(spans)-1]; !slices.Contains(taken, last) {
						taken = append(taken, last)
						located[r] = spans
						break sections
					}
				}
			}
		}
	}
	return located
}

// lines splits the spans at the ends of lines and pages, and extends them by the
// punctuation around the words. The breaks are those between pages.
func lines(text string, breaks [][]int, spans []span) []span {
	var all []span
	for _, s := range spans {
		for s.start > 0 && !unicode.IsSpace(rune(text[s.start-1])) {
			s.start--
		}
		for s.end < len(text) && !unicode.IsSpace(rune(text[s.end])) {
			s.end++
		}
		for at := s.start; at < s.end; {
			end := s.end
			if i := strings.IndexByte(text[at:s.end], '\n'); i >= 0 {
				end = at + i
			}
			line := text[at:end]
			start := at + len(line) - len(strings.TrimLeft(line, " \f"))
			if start < end && !within(breaks, start) {
				all = append(all, span{start, end})
			}
			at = end + 1
		}
	}
	return all
}
