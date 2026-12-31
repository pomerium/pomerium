package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	nameLength  = 34 // in letters, unless the name is taken
	wordsBefore = 3  // the keyword
	wordsExtra  = 4  // if the name is taken
	wordsPlace  = 3  // of the title of a section, or of a field
	wordsStart  = 6  // of the statement, if all else is taken
)

var (
	// fieldDef finds a field of a list in an RFC, whose name is enough.
	fieldDef  = regexp.MustCompile(`^(\w+ (?:REQUIRED|RECOMMENDED)\.) .*`)
	term      = regexp.MustCompile(`^"(\w+)": `)
	aside     = regexp.MustCompile(`\([^)]*\)|\[[^\]]*\]|Section [\d.]+|%x\S+|MCP-level`)
	word      = regexp.MustCompile(`\d+(?:\.\d+)+|[A-Za-z0-9]+`)
	clauseEnd = regexp.MustCompile(`[,;]`)
	shouted   = regexp.MustCompile(`^(?:MUST|SHALL|SHOULD|REQUIRED|RECOMMENDED|NOT|MAY|OPTIONAL)$`)
	servers   = regexp.MustCompile(`(?i)\b(?:authorization|resource) servers?\b`)

	noise = strings.Fields(`a an the this that these those it its their they them such any all each either both
		of to in on for with by as at from per is are be been being was were has have had and or which when
		then will if there also still therefore instead own certain other given particular appropriate
		using use uses include includes included including defined described following specified
		specification implementations mcp may note value values parameter parameters`)

	initialisms = map[string]string{
		"id": "ID", "ids": "IDs", "uri": "URI", "uris": "URIs", "url": "URL", "urls": "URLs", "http": "HTTP",
		"https": "HTTPS", "json": "JSON", "tls": "TLS", "html": "HTML", "oauth": "OAuth", "ascii": "ASCII",
	}
)

// words returns the words of text that tell it from other sentences, as a Go
// name spells them. It calls the servers AS and RS.
func words(text string) []string {
	text = aside.ReplaceAllString(text, " ")
	text = servers.ReplaceAllStringFunc(text, func(s string) string { return strings.ToUpper(s[:1]) + "S" })
	text = strings.NewReplacer("'", "", "’", "", "e.g.", "", "i.e.", "").Replace(text)
	var all []string
	for _, w := range word.FindAllString(text, -1) {
		if w != "AS" && slices.Contains(noise, strings.ToLower(w)) || len(all) == 0 && w[0] <= '9' {
			continue
		}
		w = strings.ReplaceAll(w, ".", "")
		if known, ok := initialisms[strings.ToLower(w)]; ok {
			w = known
		} else if shouted.MatchString(w) {
			w = strings.ToLower(w)
		}
		all = append(all, strings.ToUpper(w[:1])+w[1:])
	}
	return slices.Compact(all)
}

func join(words []string, most int) string {
	return strings.Join(words[:min(len(words), most)], "")
}

// name returns the term a statement defines, or the words around its keyword,
// or its first words. An attempt to tell it from others adds words first, then
// the title of its section, of the section around that, or both, and then the
// field it is about. The last one takes the first words instead.
func (s statement) name(attempt int) (string, bool) {
	extra, place := attempt, ""
	short := func(text string) string { return join(words(text), wordsPlace) }
	switch attempt - wordsExtra {
	case 1:
		extra, place = 0, short(s.section.title)
	case 2:
		extra, place = 0, short(s.section.parent)
	case 3:
		extra, place = 0, short(s.section.title)+short(s.section.parent)
	case 4:
		extra, place = 0, short(strings.ReplaceAll(s.field, "_", " "))
	case 5:
		return join(words(s.text), wordsStart), true
	case 6:
		return "", false
	}
	if place != "" {
		place = "In" + place
	}

	text := fieldDef.ReplaceAllString(s.text, "$1")
	if s.lead != "" {
		text = strings.TrimSuffix(s.lead, ":") + " " + text
	}
	var name string
	var rest []string
	if at := keyword.FindStringIndex(text); at != nil {
		clauses := clauseEnd.Split(text[:at[0]], -1)
		before := words(clauses[len(clauses)-1])
		if len(before) == 0 {
			before = words(text[:at[0]])
		}
		name = join(before, wordsBefore)
		rest = words(text[at[1]:])
		if k := text[at[0]:at[1]]; strings.Contains(k, "NOT") {
			name += "Not"
			if strings.Contains(k, "RECOMMENDED") {
				name += "Recommended"
			}
		}
	} else if m := term.FindStringSubmatch(text); m != nil {
		name = strings.Join(words(strings.ReplaceAll(m[1], "_", " ")), "")
	} else {
		rest = words(text)
	}
	for _, w := range rest {
		if len(name)+len(w) > nameLength {
			if extra == 0 {
				break
			}
			extra--
		}
		name += w
	}
	return name + place, true
}

// names returns a different name for each statement.
func names(all []statement) ([]string, error) {
	result := make([]string, len(all))
	attempts := make([]int, len(all))
	for {
		count := make(map[string]int)
		for i, s := range all {
			if result[i] == "" {
				var ok bool
				if result[i], ok = s.name(attempts[i]); !ok {
					return nil, fmt.Errorf("section %s says this twice: %s", s.section.id, s.text)
				}
			}
			count[result[i]]++
		}
		if len(count) == len(all) {
			return result, nil
		}
		for i, name := range result {
			if count[name] > 1 {
				result[i] = ""
				attempts[i]++
			}
		}
	}
}
