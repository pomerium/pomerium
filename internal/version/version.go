// Package version reports the version of this build.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"

	"golang.org/x/mod/module"
)

var (
	// ProjectName is the canonical project name.
	ProjectName = "pomerium"
	// ProjectURL is the canonical project url.
	ProjectURL = "https://www.pomerium.com"
	// Version is the module version of this build.
	Version = "v0.0.0"
	// GitCommit is the full git commit hash this binary was built from.
	GitCommit = ""
	// Timestamp is the time of the git commit this binary was built from, as a
	// UNIX timestamp.
	Timestamp = ""

	// officialBuild is set to "1" with -ldflags -X for official builds.
	officialBuild  = "0"
	runtimeVersion = runtime.Version()
)

func init() {
	if info, ok := debug.ReadBuildInfo(); ok {
		setFromBuildInfo(info)
	}
}

const modulePath = "github.com/pomerium/pomerium"

// setFromBuildInfo populates the version variables from the module and
// version control information the go command embeds in binaries it builds.
func setFromBuildInfo(info *debug.BuildInfo) {
	if info.Main.Path != modulePath {
		setFromDependency(info.Deps)
		return
	}

	if v := info.Main.Version; v != "" && v != "(devel)" {
		Version = v
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			GitCommit = s.Value
		case "vcs.time":
			if t, err := time.Parse(time.RFC3339, s.Value); err == nil {
				Timestamp = strconv.FormatInt(t.Unix(), 10)
			}
		}
	}
}

// setFromDependency populates the version variables when pomerium is built as
// a dependency of another module, such as the ingress controller.
func setFromDependency(deps []*debug.Module) {
	for _, dep := range deps {
		if dep.Path != modulePath {
			continue
		}
		// a module replaced by a directory has no version of its own
		if dep.Replace != nil && dep.Replace.Version != "" && dep.Replace.Version != "(devel)" {
			dep = dep.Replace
		}
		if dep.Version == "" || dep.Version == "(devel)" {
			return
		}
		Version = dep.Version
		if !module.IsPseudoVersion(Version) {
			return
		}
		if rev, err := module.PseudoVersionRev(Version); err == nil {
			GitCommit = rev
		}
		if t, err := module.PseudoVersionTime(Version); err == nil {
			Timestamp = strconv.FormatInt(t.Unix(), 10)
		}
		return
	}
}

// IsOfficialBuild returns true if this is an official build.
func IsOfficialBuild() bool {
	return officialBuild == "1"
}

// License returns the name and URL of the license governing this build.
func License() (name, url string) {
	if IsOfficialBuild() {
		return "Pomerium Community Edition License 1.0",
			"https://github.com/pomerium/pomerium/blob/main/licenses/POMERIUM-COMMUNITY-LICENSE-1.0.txt"
	}
	return "Apache License 2.0", "https://github.com/pomerium/pomerium/blob/main/LICENSE"
}

// BuildTime returns the time of the git commit this binary was built from, in
// RFC 3339 format, or "" if unknown.
func BuildTime() string {
	tm, err := strconv.Atoi(Timestamp)
	if err != nil {
		return ""
	}
	return time.Unix(int64(tm), 0).UTC().Format(time.RFC3339)
}

// FullVersion returns the same thing as Version.
func FullVersion() string {
	return Version
}

// ReleaseVersion returns the version of the release this build is based on:
// Version for a tagged build, or the base tag of a pseudo-version (e.g.
// v0.34.0 for v0.34.1-0.20261207193019-f4e8e07a53e4).
func ReleaseVersion() string {
	if !module.IsPseudoVersion(Version) {
		return Version
	}
	base, err := module.PseudoVersionBase(Version)
	if err != nil || base == "" {
		return "v0.0.0"
	}
	return base
}

// UserAgent returns a user-agent string as specified in RFC 2616:14.43
// https://tools.ietf.org/html/rfc2616
func UserAgent() string {
	return fmt.Sprintf("%s/%s (+%s; %s; %s)", ProjectName, Version, ProjectURL, GitCommit[:min(len(GitCommit), 12)], runtimeVersion)
}
