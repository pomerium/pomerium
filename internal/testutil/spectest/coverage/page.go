package coverage

import (
	_ "embed" // for the template
	"fmt"
	"html"
	"html/template"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/pomerium/pomerium/internal/testutil/spectest"
)

//go:embed page.gohtml
var pageSource string

var pageTemplate = template.Must(template.New("page").Parse(pageSource))

type page struct {
	Name, Title string
	Counts      []count
	Apply       int // rules that are not out of scope
	Sections    []section
	Markdown    bool
	Diagrams    bool
	Others      []*page
}

type count struct {
	Status status
	N      int
}

// A section starts with a heading, except for the first one.
type section struct {
	Anchor string
	Rules  []note
	Rows   []row
}

// NoRules reports whether the section has text, but no rules.
func (s section) NoRules() bool {
	return len(s.Rules) == 0 && slices.ContainsFunc(s.Rows, func(r row) bool { return !r.Heading && !r.Furniture })
}

// A row is a paragraph, and the notes on the requirements in it.
type row struct {
	Heading, Furniture bool
	Diagram            bool // in Mermaid
	Text               template.HTML
	Blank              int // lines after it
	Notes              []note
}

// A note is about a requirement.
type note struct {
	ID          int
	Name        string
	Status      status
	Declaration template.URL
	Tests       []test
	Deviations  []test
	Why         string
	Repeats     *other
	Refers      *refers
	Others      []other
}

// Reasons returns the deviations with a different reason or ticket.
func (n note) Reasons() []test {
	var reasons []test
	for _, d := range n.Deviations {
		if !slices.ContainsFunc(reasons, func(r test) bool { return r.Why == d.Why && r.Ticket == d.Ticket }) {
			reasons = append(reasons, d)
		}
	}
	return reasons
}

type test struct {
	Name        string
	URL         template.URL
	Why, Ticket string
}

// An other is a requirement that a note leads to.
type other struct {
	Page, Name string
	Status     status
}

// A refers is what a note says about a spectest.Reference.
type refers struct {
	Sections []place
	Document *place // nil if it is the one with the note
}

type place struct{ Title, URL string }

func newRefers(r spectest.Requirement, reference spectest.Reference, titles map[string]string) *refers {
	pkg := pageName(reference.Document)
	to := &refers{}
	if pkg != packageName(r) {
		to.Document = &place{reference.Document.Title, pkg + ".html"}
	}
	for _, s := range reference.Sections {
		if unicode.IsDigit(rune(s[0])) {
			s = "section-" + s
		}
		url := pkg + ".html#" + s
		to.Sections = append(to.Sections, place{titles[url], url})
	}
	return to
}

// sectionTitles returns the title of every section, by the URL of its place.
func (s Site) sectionTitles() (map[string]string, error) {
	titles := make(map[string]string)
	for _, d := range s.Documents {
		text, markdown, err := s.readText(d)
		if err != nil {
			return nil, err
		}
		for _, h := range headings(text, markdown) {
			titles[pageName(d)+".html#"+h.anchor] = h.title
		}
	}
	return titles, nil
}

func pageName(d spectest.Document) string { return path.Dir(d.File) }

func (s Site) readText(d spectest.Document) (text string, markdown bool, err error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, d.File))
	return string(b), path.Ext(d.File) == ".mdx", err
}

// pages returns a page for each document.
func (s Site) pages() ([]*page, error) {
	cited, err := spectest.Cited(os.DirFS(s.Tests), s.Package)
	if err != nil {
		return nil, err
	}
	declared, err := spectest.Declared(os.DirFS(s.Dir))
	if err != nil {
		return nil, err
	}
	titles, err := s.sectionTitles()
	if err != nil {
		return nil, err
	}
	b := builder{Site: s, cited: cited, declared: declared, titles: titles, statuses: make(map[spectest.Requirement]status)}
	for _, d := range s.Documents {
		for _, r := range d.Requirements {
			b.statuses[r] = s.statusOf(r, cited[r.Name()])
		}
	}
	var pages []*page
	for _, d := range s.Documents {
		p, err := b.page(d)
		if err != nil {
			return nil, err
		}
		pages = append(pages, p)
	}
	for _, p := range pages {
		p.Others = pages
	}
	return pages, nil
}

type builder struct {
	Site
	cited    map[string][]spectest.Citation
	declared map[string]spectest.Declaration
	titles   map[string]string // of sections
	statuses map[spectest.Requirement]status
}

// source returns a link that opens a file in the editor.
func source(dir, file string, line int) template.URL {
	return template.URL(fmt.Sprintf("vscode://file%s:%d", filepath.Join(dir, file), line))
}

func (b builder) other(r spectest.Requirement) other {
	return other{Page: packageName(r), Name: r.Name(), Status: b.statuses[r]}
}

func (b builder) note(id int, r spectest.Requirement) note {
	declaration := b.declared[r.Name()]
	n := note{ID: id, Name: r.Name(), Status: b.statuses[r], Declaration: source(b.Dir, declaration.File, declaration.Line)}
	for _, c := range b.cited[r.Name()] {
		t := test{Name: c.Test, URL: source(b.Tests, c.File, c.Line), Why: c.Deviation, Ticket: c.Ticket}
		if c.Deviation == "" {
			n.Tests = append(n.Tests, t)
			continue
		}
		n.Deviations = append(n.Deviations, t)
	}
	n.Why = b.Why(r)
	if original := b.Original(r); original != "" {
		o := b.other(original)
		n.Repeats = &o
	}
	if reference, ok := b.Refers(r); ok {
		n.Refers = newRefers(r, reference, b.titles)
		if len(reference.Sections) > 0 {
			for _, q := range reference.Requirements() {
				n.Others = append(n.Others, b.other(q))
			}
		}
	}
	return n
}

var (
	blankLines = regexp.MustCompile(`\n(?:[ \f]*\n)+`)
	diagram    = regexp.MustCompile("(?ms)^```mermaid$.*?^```$")
	startsLine = regexp.MustCompile(`^(?:$|[-*:] |\d+\. |[|#<>]|---|(?:sidebarTitle|description): |\[[^\]]+\]: )`) // in Markdown
	listItem   = regexp.MustCompile(`^ *(?:(?:[-:]|\d+\.) +)?`)
)

// unwrap joins the lines of each Markdown paragraph.
func unwrap(text string) string {
	var b strings.Builder
	code, continues := false, false
	for line := range strings.SplitSeq(text, "\n") {
		trimmed := strings.TrimSpace(line)
		fence := strings.HasPrefix(trimmed, "```")
		switch {
		case continues && !code && !fence && !startsLine.MatchString(trimmed):
			b.WriteString(" " + trimmed)
			continue
		case b.Len() > 0:
			b.WriteString("\n")
		}
		b.WriteString(line)
		code = code != fence
		continues = trimmed != "" && !fence && (listItem.FindString(line) != "" || !startsLine.MatchString(trimmed))
	}
	return b.String()
}

func (b builder) page(d spectest.Document) (*page, error) {
	text, markdown, err := b.readText(d)
	if err != nil {
		return nil, err
	}
	if markdown {
		text = unwrap(text)
	}
	all := headings(text, markdown)
	breaks := pageBreak.FindAllStringIndex(text, -1)
	located := locate(text, all, d, b.declared)

	p := &page{Name: pageName(d), Title: d.Title, Markdown: markdown}
	counts := make(map[status]int)
	introductions := make(map[span]int) // of lists, by how many requirements have it
	var notes []note
	for i, r := range d.Requirements {
		if len(located[r]) == 0 {
			return nil, fmt.Errorf("%s is not in the text of %s", r.Name(), d.Title)
		}
		counts[b.statuses[r]]++
		introductions[located[r][0]]++
		notes = append(notes, b.note(i, r))
	}
	for _, s := range statuses {
		p.Counts = append(p.Counts, count{s, counts[s]})
	}
	p.Apply = len(d.Requirements) - counts[outOfScope]

	var marks []mark
	at := make([]int, len(notes)) // where the note belongs
	for i, r := range d.Requirements {
		spans := located[r]
		at[i] = spans[0].start
		if introductions[spans[0]] > 1 {
			at[i] = spans[len(spans)-1].start
		}
		size := 0
		for _, s := range spans {
			size += s.end - s.start
		}
		for _, l := range lines(text, breaks, spans) {
			marks = append(marks, mark{span: l, note: &notes[i], size: size})
		}
	}

	p.Sections = []section{{Anchor: "front"}}
	diagrams := diagram.FindAllStringIndex(text, -1)
	p.Diagrams = len(diagrams) > 0
	start := 0
	for _, blank := range append(blankLines.FindAllStringIndex(text, -1), []int{len(text), len(text)}) {
		if slices.ContainsFunc(diagrams, func(d []int) bool { return d[0] < blank[0] && blank[0] < d[1] }) {
			continue
		}
		for start < blank[0] {
			end := blank[0]
			heads := false
			for _, h := range all {
				if h.start == start {
					heads = true
					p.Sections = append(p.Sections, section{Anchor: h.anchor})
				} else if start < h.start && h.start < end {
					end = h.start - 1
				}
			}
			s := &p.Sections[len(p.Sections)-1]
			w := row{Heading: heads, Text: highlight(text, span{start, end}, marks)}
			if markdown {
				w.Text = highlightLines(text, span{start, end}, marks)
			}
			w.Furniture = within(breaks, start)
			w.Diagram = slices.ContainsFunc(diagrams, func(d []int) bool { return d[0] == start })
			if end == blank[0] {
				w.Blank = strings.Count(text[blank[0]:blank[1]], "\n") - 1
			}
			for i := range notes {
				if start <= at[i] && at[i] < end {
					w.Notes = append(w.Notes, notes[i])
					s.Rules = append(s.Rules, notes[i])
				}
			}
			s.Rows = append(s.Rows, w)
			start = end + 1
		}
		start = blank[1]
	}
	return p, nil
}

// A mark is a part of a line that a requirement is on.
type mark struct {
	span
	note *note
	size int // of the requirement
}

// highlightLines is highlight for lines that the page wraps.
func highlightLines(text string, s span, marks []mark) template.HTML {
	var out strings.Builder
	at := s.start
	for line := range strings.Lines(text[s.start:s.end]) {
		fmt.Fprintf(&out, `<span class="l" style="--i:%d">%s</span>`,
			len(listItem.FindString(line)), highlight(text, span{at, at + len(line)}, marks))
		at += len(line)
	}
	return template.HTML(out.String())
}

// highlight returns the text in s as HTML. Where requirements overlap, the color is
// that of the shortest.
func highlight(text string, s span, marks []mark) template.HTML {
	edges := []int{s.start, s.end}
	marks = slices.DeleteFunc(slices.Clone(marks), func(m mark) bool { return m.end <= s.start || s.end <= m.start })
	for _, m := range marks {
		edges = append(edges, max(m.start, s.start), min(m.end, s.end))
	}
	slices.Sort(edges)
	edges = slices.Compact(edges)

	var out strings.Builder
	for i, start := range edges[:len(edges)-1] {
		escaped := html.EscapeString(strings.ReplaceAll(text[start:edges[i+1]], "\f", ""))
		var ids []string
		var shortest *mark
		for j, m := range marks {
			if m.start <= start && start < m.end {
				ids = append(ids, fmt.Sprint(m.note.ID))
				if shortest == nil || m.size < shortest.size {
					shortest = &marks[j]
				}
			}
		}
		if shortest == nil {
			out.WriteString(escaped)
			continue
		}
		fmt.Fprintf(&out, `<mark class="%s" data-n="%s" data-top="%d">%s</mark>`,
			shortest.note.Status.Class(), strings.Join(ids, " "), shortest.note.ID, escaped)
	}
	return template.HTML(out.String())
}
