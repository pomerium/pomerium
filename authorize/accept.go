package authorize

import (
	"cmp"
	"maps"
	"mime"
	"slices"
	"strconv"
	"strings"
)

type acceptRange struct {
	typeName    string
	subtypeName string
	params      map[string]string
	q           float64
}

func (r acceptRange) supports(mediaType string) bool {
	mt, params, err := mime.ParseMediaType(mediaType)
	if err != nil {
		return false
	}
	if r.typeName == "*" {
		return true
	}
	if r.subtypeName == "*" {
		return strings.HasPrefix(mt, r.typeName+"/")
	}
	if mt != r.typeName+"/"+r.subtypeName {
		return false
	}
	return maps.Equal(params, r.params)
}

func (r acceptRange) specificity() int {
	if r.typeName == "*" {
		return 0
	}
	if r.subtypeName == "*" {
		return 1
	}
	return 2
}

// mostAcceptableMediaType parses an HTTP Accept header (RFC 9110 Section 12.5.1)
// and returns the highest-ranked media type from candidates supported by the header,
// or the empty string if the header is invalid or matches none of the candidates.
func mostAcceptableMediaType(header string, candidates []string) string {
	var ranges []acceptRange
	for part := range strings.SplitSeq(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		mediaType, params, err := mime.ParseMediaType(part)
		if err != nil {
			return ""
		}
		typeName, subtypeName, ok := strings.Cut(mediaType, "/")
		if !ok || (typeName == "*" && subtypeName != "*") {
			return ""
		}

		q := 1.0
		if rawQ, hasQ := params["q"]; hasQ {
			parsedQ, err := strconv.ParseFloat(rawQ, 64)
			if err != nil || !(parsedQ >= 0 && parsedQ <= 1) {
				return ""
			}
			q = parsedQ
			delete(params, "q")
		}
		if q == 0 {
			continue
		}

		ranges = append(ranges, acceptRange{
			typeName:    typeName,
			subtypeName: subtypeName,
			params:      params,
			q:           q,
		})
	}

	slices.SortStableFunc(ranges, func(a, b acceptRange) int {
		return cmp.Or(
			cmp.Compare(b.q, a.q),
			cmp.Compare(b.specificity(), a.specificity()),
			cmp.Compare(len(b.params), len(a.params)),
		)
	})

	for _, r := range ranges {
		for _, candidate := range candidates {
			if r.supports(candidate) {
				return candidate
			}
		}
	}
	return ""
}
