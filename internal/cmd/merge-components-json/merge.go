package main

import (
	"strings"

	"golang.org/x/mod/semver"
)

// MergeComponents merges three versions of a components map by picking the highest
// semver version for each component key.
func MergeComponents(ancestor, ours, theirs map[string]string) map[string]string {
	// Collect all keys from all three maps
	keys := make(map[string]struct{})
	for k := range ancestor {
		keys[k] = struct{}{}
	}
	for k := range ours {
		keys[k] = struct{}{}
	}
	for k := range theirs {
		keys[k] = struct{}{}
	}

	result := make(map[string]string)
	for k := range keys {
		result[k] = maxVersion(ancestor[k], ours[k], theirs[k])
	}

	return result
}

// maxVersion returns the highest semver version from the given versions.
// Empty strings are ignored. If all versions are empty, returns empty string.
func maxVersion(versions ...string) string {
	var highestSemver string
	var highestRaw string

	for _, v := range versions {
		if v == "" {
			continue
		}

		parsed := normalizeSemVer(v)
		if parsed == "" {
			// If we can't parse it, treat it as a valid version string
			// and use string comparison as fallback
			if highestRaw == "" || v > highestRaw {
				highestRaw = v
				highestSemver = ""
			}
			continue
		}

		if highestSemver == "" || semver.Compare(parsed, highestSemver) > 0 {
			highestSemver = parsed
			highestRaw = v
		}
	}

	return highestRaw
}

func normalizeSemVer(version string) string {
	v := strings.TrimPrefix(version, "v")
	core, suffix := v, ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		core, suffix = v[:i], v[i:]
	}
	parts := strings.Split(core, ".")
	if len(parts) > 3 {
		return ""
	}
	for i, p := range parts {
		if p == "" {
			return ""
		}
		for j := range len(p) {
			if p[j] < '0' || p[j] > '9' {
				return ""
			}
		}
		p = strings.TrimLeft(p, "0")
		if p == "" {
			p = "0"
		}
		parts[i] = p
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	return semver.Canonical("v" + strings.Join(parts, ".") + suffix)
}
