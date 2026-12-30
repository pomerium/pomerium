// Package config contains protobuf definitions for config.
package config

import (
	"strings"

	"golang.org/x/mod/semver"
)

// IsSet returns true if one of the route redirect options has been chosen.
func (rr *RouteRedirect) IsSet() bool {
	if rr == nil {
		return false
	}

	return rr.StripQuery != nil ||
		rr.ResponseCode != nil ||
		rr.PrefixRewrite != nil ||
		rr.PathRedirect != nil ||
		rr.PortRedirect != nil ||
		rr.HostRedirect != nil ||
		rr.SchemeRedirect != nil ||
		rr.HttpsRedirect != nil
}

func (x *Config) GetId() string { //nolint
	return x.Name
}

func (x *Settings) HasBrandingOptions() bool {
	return x.GetPrimaryColor() != "" ||
		x.GetSecondaryColor() != "" ||
		x.GetDarkmodePrimaryColor() != "" ||
		x.GetDarkmodeSecondaryColor() != "" ||
		x.GetLogoUrl() != "" ||
		x.GetFaviconUrl() != "" ||
		x.GetErrorMessageFirstParagraph() != ""
}

func (x *VersionedConfig) IsApplicable(versions map[string]string) bool {
	for _, c := range x.GetConditions() {
		if !c.IsApplicable(versions) {
			return false
		}
	}
	return true
}

func (c *VersionedConfig_Condition) IsApplicable(versions map[string]string) bool {
	v, exists := versions[c.GetFeature()]
	version := stripPrerelease(v)
	if c.AtLeast != nil {
		required := normalizeSemVer(*c.AtLeast)
		if version == "" || required == "" || semver.Compare(version, required) < 0 {
			return false
		}
	}
	if c.LessThan != nil && exists {
		required := normalizeSemVer(*c.LessThan)
		if version == "" || required == "" || semver.Compare(version, required) >= 0 {
			return false
		}
	}
	return true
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

// stripPrerelease strips prerelease and build metadata so dev builds match their base release.
func stripPrerelease(version string) string {
	v := normalizeSemVer(version)
	return strings.TrimSuffix(v, semver.Prerelease(v))
}
