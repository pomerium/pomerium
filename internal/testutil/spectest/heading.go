package spectest

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	// RFCHeading matches a heading of an RFC, with its number and its title.
	RFCHeading = regexp.MustCompile(`(?m)^(?:Appendix )?([A-Z]|\d+(?:\.\d+)*|[A-Z](?:\.\d+)+)\. {1,3}(\S.*)$`)
	// MarkdownHeading matches a heading in Markdown, with its title.
	MarkdownHeading = regexp.MustCompile(`(?m)^#{1,6} +(.*)$`)

	notInAnchor = regexp.MustCompile(`[^a-z0-9$&+_ -]`)
)

// HeadingAnchors counts the headings of a document by their anchor.
type HeadingAnchors map[string]int

// Next returns the anchor of the next heading, given its title in Markdown or
// its number in an RFC.
func (a HeadingAnchors) Next(id string, markdown bool) string {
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
