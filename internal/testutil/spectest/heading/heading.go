// Package heading finds the headings of a document and their anchors, for the
// generator of the requirements and for the pages that the requirements link to.
package heading

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	// RFC matches a heading, with its number and its title.
	RFC = regexp.MustCompile(`(?m)^(?:Appendix )?([A-Z]|\d+(?:\.\d+)*|[A-Z](?:\.\d+)+)\. {1,3}(\S.*)$`)
	// Markdown matches a heading, with its title.
	Markdown = regexp.MustCompile(`(?m)^#{1,6} +(.*)$`)

	notInAnchor = regexp.MustCompile(`[^a-z0-9$&+_ -]`)
)

// Anchors counts the headings of a document by their anchor.
type Anchors map[string]int

// Next returns the anchor of the next heading, given its title in Markdown or
// its number in an RFC.
func (a Anchors) Next(id string, markdown bool) string {
	anchor := "section-" + id
	switch {
	case markdown:
		anchor = strings.ReplaceAll(notInAnchor.ReplaceAllString(strings.ToLower(id), ""), " ", "-")
	case id[0] >= 'A':
		anchor = "appendix-" + id
	}
	if a[anchor]++; a[anchor] > 1 {
		anchor += "-" + strconv.Itoa(a[anchor])
	}
	return anchor
}
