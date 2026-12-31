package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/pomerium/pomerium/internal/testutil/spectest"
)

// A section is a heading and the blocks of text up to the next heading.
type section struct {
	id, title string
	parent    string // its title
	anchor    string
	blocks    []block
}

// A block is a paragraph, a list item, a row of a table or a code block.
type block struct {
	text   string
	indent int // more than that of the text that introduces it
	code   bool
	// lead is the text that introduces the list the block is an item of.
	lead string
}

// A statement is a requirement as the document words it.
type statement struct {
	section section
	field   string // that the list item with the statement describes, if any
	// lead is set if text is not a sentence without it.
	lead, text string
	items      []string // the list that text introduces, if it ends with a colon
	previous   string   // the sentence before text, if any
}

var (
	pageBreak = regexp.MustCompile(`(?m)\n*^.*\[Page \d+\]\s*\n\f\n.*\n+`)

	bullet     = regexp.MustCompile(`^( *)(?:[*+-]|o|\d+\.) +(.*)$`)
	link       = regexp.MustCompile(`\[([^\]]*)\](?:\([^)]*\)|\[[^\]]*\])`)
	notText    = regexp.MustCompile(`^(?:\[[^\]]+\]: \S+|</?[A-Z]\w*>)$`) // the target of links, or a tag
	emphasis   = regexp.MustCompile(`(^|\W)_([^_]+)_(\W|$)`)
	quoted     = regexp.MustCompile(`^ *"\w+": `)
	rowRule    = regexp.MustCompile(`^[| -]*$`)
	hyphenated = regexp.MustCompile(`(\w-)\n\s*(\w)`)

	// keyword finds what RFC 2119 calls a requirement or a recommendation.
	// MAY and OPTIONAL require nothing.
	keyword     = regexp.MustCompile(`\b(?:MUST|SHALL|SHOULD|REQUIRED|(?:NOT )?RECOMMENDED)(?: NOT)?\b`)
	definition  = regexp.MustCompile(`["'](?:MUST|SHALL|SHOULD|REQUIRED|(?:NOT )?RECOMMENDED)(?: NOT)?["']`)
	sentenceEnd = regexp.MustCompile(`[.!?][")\]]* +["(\[]*[A-Z]`)
	bare        = regexp.MustCompile(`(?:^\w+|:) (?:REQUIRED|RECOMMENDED)\.$`)
	field       = regexp.MustCompile(`^([a-z][a-z_]*) [A-Z]`)
	leadsList   = regexp.MustCompile(`\b(?:MUST|SHALL|SHOULD)(?: NOT)?:$`)
)

// split returns the sections of a document. The first is what precedes the
// first heading.
func split(text string, markdown bool) []section {
	text = pageBreak.ReplaceAllStringFunc(text, func(string) string { return "\n\f\n" })
	all := []section{{id: "front"}}
	var p paragraphs
	flush := func() {
		all[len(all)-1].blocks = p.done()
		p = paragraphs{}
	}
	outline := make(map[string]string) // titles by number or by depth
	fenced := false
	var code []string
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, " \n")
		if markdown {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				if fenced = !fenced; fenced {
					p.end()
				} else {
					p.code(strings.Join(code, "\n"))
				}
				code = nil
				continue
			}
			if fenced {
				code = append(code, line)
				continue
			}
			line = strings.TrimPrefix(line, "> ")
			if m := spectest.MarkdownHeading.FindStringSubmatch(line); m != nil {
				flush()
				depth, title := strings.Index(line, " "), plain(m[1])
				outline[strings.Repeat("#", depth)] = title
				all = append(all, section{id: title, title: title, parent: outline[strings.Repeat("#", depth-1)]})
				continue
			}
			line = strings.TrimSuffix(line, `\`)
			if notText.MatchString(line) {
				p.end()
				continue
			}
		} else if m := spectest.RFCHeading.FindStringSubmatch(line); m != nil {
			flush()
			outline[m[1]] = plain(m[2])
			all = append(all, section{
				id: m[1], title: plain(m[2]), parent: outline[m[1][:max(0, strings.LastIndex(m[1], "."))]],
			})
			continue
		}
		p.add(line)
	}
	flush()
	anchors := make(spectest.HeadingAnchors)
	for i, s := range all {
		all[i].anchor = anchors.Next(s.id, markdown)
	}
	return all
}

// paragraphs collects the lines of a section into blocks.
type paragraphs struct {
	blocks []block
	leads  []lead
	lines  []string
	indent int
	broken bool // by the end of a page
}

type lead struct {
	indent int
	text   string
}

func (p *paragraphs) add(line string) {
	if line == "\f" {
		p.broken = len(p.lines) > 0
		return
	}
	if line == "" {
		if !p.broken {
			p.end()
		}
		return
	}
	m := bullet.FindStringSubmatch(line)
	row := strings.HasPrefix(strings.TrimSpace(line), "|")
	if p.broken && (m != nil || strings.ContainsAny(p.lines[len(p.lines)-1][len(p.lines[len(p.lines)-1])-1:], ".:")) || m != nil || row {
		p.end()
	}
	p.broken = false
	if len(p.lines) == 0 {
		p.indent = len(line) - len(strings.TrimLeft(line, " "))
		if m != nil {
			p.indent, line = len(m[1])+1, m[2]
		} else if row || quoted.MatchString(line) {
			p.indent++
		}
	}
	p.lines = append(p.lines, strings.TrimSpace(line))
}

func (p *paragraphs) end() {
	if len(p.lines) == 0 {
		return
	}
	text := plain(strings.Join(p.lines, "\n"))
	p.lines, p.broken = nil, false
	p.leads = slices.DeleteFunc(p.leads, func(l lead) bool { return l.indent >= p.indent })
	b := block{text: text, indent: p.indent}
	if len(p.leads) > 0 {
		b.lead = p.leads[len(p.leads)-1].text
	}
	p.blocks = append(p.blocks, b)
	if strings.HasSuffix(text, ":") {
		s := sentences(text)
		p.leads = append(p.leads, lead{p.indent, s[len(s)-1]})
	}
}

func (p *paragraphs) code(text string) {
	b := block{text: strings.Join(strings.Fields(text), " "), code: true}
	if n := len(p.blocks); n > 0 && strings.HasSuffix(p.blocks[n-1].text, ":") {
		b.indent = p.blocks[n-1].indent + 1
	}
	p.blocks = append(p.blocks, b)
}

func (p *paragraphs) done() []block {
	p.end()
	return p.blocks
}

// plain removes line breaks and Markdown.
func plain(text string) string {
	text = link.ReplaceAllString(text, "$1")
	text = hyphenated.ReplaceAllString(text, "$1$2")
	text = strings.Join(strings.Fields(strings.NewReplacer("`", "", "**", "").Replace(text)), " ")
	return emphasis.ReplaceAllString(text, "$1$2$3")
}

func sentences(text string) []string {
	var all []string
	start := 0
	for _, m := range sentenceEnd.FindAllStringIndex(text, -1) {
		end := m[0] + strings.Index(text[m[0]:], " ")
		if before := text[start:end]; !strings.HasSuffix(before, "e.g.") && !strings.HasSuffix(before, "i.e.") {
			all = append(all, before)
			start = end + 1
		}
	}
	return append(all, text[start:])
}

// items returns the list that the block at i introduces.
func (s section) items(i int) []string {
	var all []string
	for _, b := range s.blocks[i+1:] {
		if b.indent <= s.blocks[i].indent || b.indent < s.blocks[i+1].indent {
			break
		}
		if !rowRule.MatchString(b.text) {
			all = append(all, strings.Trim(b.text, "| "))
		}
	}
	return all
}

// extract returns every sentence with a keyword, and every item of a list that
// a keyword introduces. It adds what the document's also quotes, where the
// document first says it.
func extract(d document, text string) ([]statement, error) {
	var all []statement
	missing := slices.Clone(d.also)
	keywords := 0
	for _, s := range split(text, d.markdown) {
		for i, b := range s.blocks {
			if b.code {
				continue
			}
			keywords += count(b.text)
			found := b.statements()
			items := s.items(i)
			if leadsList.MatchString(b.text) && len(items) == 0 {
				return nil, fmt.Errorf("%s introduces no list: %s", d.file(), b.text)
			}
			for _, st := range found {
				st.section = s
				if m := field.FindStringSubmatch(b.text); m != nil {
					st.field = m[1]
				}
				if strings.HasSuffix(st.text, ":") {
					if st.items = items; len(items) == 0 {
						return nil, fmt.Errorf("%s introduces no list: %s", d.file(), st.text)
					}
				}
				all = append(all, st)
			}
			for _, quote := range d.also {
				at := slices.Index(missing, quote)
				if at < 0 || !strings.Contains(b.text, quote) {
					continue
				}
				missing = slices.Delete(missing, at, at+1)
				if slices.ContainsFunc(found, func(st statement) bool { return strings.Contains(st.text, quote) }) {
					return nil, fmt.Errorf("%s: this is extracted without also: %s", d.file(), quote)
				}
				st := statement{section: s, text: quote}
				if strings.HasSuffix(quote, ":") {
					st.items = items
				}
				all = append(all, st)
			}
		}
	}
	if n := count(text); n != keywords {
		return nil, fmt.Errorf("%s has %d keywords, but %d in its paragraphs", d.file(), n, keywords)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%s does not say: %s", d.file(), strings.Join(missing, "\n"))
	}
	return joinRepeated(all), nil
}

// joinRepeated joins a sentence that its section repeats to the statement before it.
func joinRepeated(all []statement) []statement {
	type place struct{ section, text string }
	times := make(map[place]int)
	for _, st := range all {
		times[place{st.section.anchor, st.text}]++
	}
	var joined []statement
	for i, st := range all {
		if times[place{st.section.anchor, st.text}] > 1 && st.field == "" && i > 0 && st.previous == all[i-1].text {
			joined[len(joined)-1].text += " " + st.text
			continue
		}
		joined = append(joined, st)
	}
	return joined
}

func count(text string) int {
	return len(keyword.FindAllString(definition.ReplaceAllString(text, ""), -1))
}

func (b block) statements() []statement {
	if leadsList.MatchString(b.lead) {
		return []statement{{lead: b.lead, text: b.text}}
	}
	var all []statement
	previous := ""
	parts := sentences(b.text)
	for i := 0; i < len(parts); i++ {
		s := parts[i]
		at := keyword.FindStringIndex(definition.ReplaceAllString(s, ""))
		if bare.MatchString(s) && i+1 < len(parts) { // "code": REQUIRED. or issuer REQUIRED.
			i++
			s += " " + parts[i]
		}
		switch {
		case at == nil:
		case leadsList.MatchString(s):
		case at[0] > 0:
			all = append(all, statement{text: s, previous: previous})
		case previous == "":
			all = append(all, statement{lead: b.lead, text: s})
		case len(all) > 0 && strings.HasSuffix(all[len(all)-1].text, previous):
			all[len(all)-1].text += " " + s
		default:
			all = append(all, statement{text: previous + " " + s})
		}
		previous = s
	}
	return all
}
