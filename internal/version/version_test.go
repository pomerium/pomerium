package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"

	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
)

func resetVars(t *testing.T) {
	t.Helper()
	oldVersion, oldGitCommit, oldTimestamp := Version, GitCommit, Timestamp
	t.Cleanup(func() { Version, GitCommit, Timestamp = oldVersion, oldGitCommit, oldTimestamp })
	Version, GitCommit, Timestamp = "v0.0.0", "", ""
}

func TestSetFromBuildInfo(t *testing.T) {
	settings := []debug.BuildSetting{
		{Key: "vcs", Value: "git"},
		{Key: "vcs.revision", Value: "f4e8e07a53e4dfb3c1559b0f732c721d9ee08bc1"},
		{Key: "vcs.time", Value: "2026-12-07T19:30:19Z"},
	}

	for _, tc := range []struct {
		name         string
		mainVersion  string
		settings     []debug.BuildSetting
		expect       string
		expectCommit string
		expectTime   string
	}{
		{"release", "v0.34.0", settings, "v0.34.0", "f4e8e07a53e4dfb3c1559b0f732c721d9ee08bc1", "2026-12-07T19:30:19Z"},
		{"pseudo-version", "v0.34.1-0.20261207193019-f4e8e07a53e4", settings, "v0.34.1-0.20261207193019-f4e8e07a53e4", "f4e8e07a53e4dfb3c1559b0f732c721d9ee08bc1", "2026-12-07T19:30:19Z"},
		{"pre-release pseudo-version", "v0.32.5-rc.1.0.20260401014808-46f024028a04", settings, "v0.32.5-rc.1.0.20260401014808-46f024028a04", "f4e8e07a53e4dfb3c1559b0f732c721d9ee08bc1", "2026-12-07T19:30:19Z"},
		{"dirty", "v0.34.0+dirty", settings, "v0.34.0+dirty", "f4e8e07a53e4dfb3c1559b0f732c721d9ee08bc1", "2026-12-07T19:30:19Z"},
		{"dirty pseudo-version", "v0.34.1-0.20261207193019-f4e8e07a53e4+dirty", settings, "v0.34.1-0.20261207193019-f4e8e07a53e4+dirty", "f4e8e07a53e4dfb3c1559b0f732c721d9ee08bc1", "2026-12-07T19:30:19Z"},
		{"no vcs info", "(devel)", nil, "v0.0.0", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetVars(t)
			setFromBuildInfo(&debug.BuildInfo{
				Main:     debug.Module{Path: "github.com/pomerium/pomerium", Version: tc.mainVersion},
				Settings: tc.settings,
			})
			assert.Equal(t, tc.expect, FullVersion())
			assert.Equal(t, tc.expectCommit, GitCommit)
			assert.Equal(t, tc.expectTime, BuildTime())
		})
	}
}

// When pomerium is a dependency of another module (e.g. the ingress
// controller), the main module and vcs settings describe that module, so the
// version must come from the dependency instead.
func TestSetFromBuildInfoDependency(t *testing.T) {
	settings := []debug.BuildSetting{
		{Key: "vcs", Value: "git"},
		{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
		{Key: "vcs.time", Value: "2026-01-01T00:00:00Z"},
	}
	main := debug.Module{Path: "github.com/pomerium/ingress-controller", Version: "v0.32.0"}

	for _, tc := range []struct {
		name         string
		deps         []*debug.Module
		expect       string
		expectCommit string
		expectTime   string
	}{
		{
			"release",
			[]*debug.Module{{Path: "github.com/pomerium/pomerium", Version: "v0.34.0"}},
			"v0.34.0", "", "",
		},
		{
			"pseudo-version",
			[]*debug.Module{{Path: "github.com/pomerium/pomerium", Version: "v0.34.1-0.20261207193019-f4e8e07a53e4"}},
			"v0.34.1-0.20261207193019-f4e8e07a53e4", "f4e8e07a53e4", "2026-12-07T19:30:19Z",
		},
		{
			"replaced with a version",
			[]*debug.Module{{
				Path: "github.com/pomerium/pomerium", Version: "v0.34.0",
				Replace: &debug.Module{Path: "github.com/example/pomerium", Version: "v0.34.1-0.20261207193019-f4e8e07a53e4"},
			}},
			"v0.34.1-0.20261207193019-f4e8e07a53e4", "f4e8e07a53e4", "2026-12-07T19:30:19Z",
		},
		{
			"replaced with a directory",
			[]*debug.Module{{
				Path: "github.com/pomerium/pomerium", Version: "v0.34.0",
				Replace: &debug.Module{Path: "../pomerium", Version: "(devel)"},
			}},
			"v0.34.0", "", "",
		},
		{
			"not a dependency",
			[]*debug.Module{{Path: "github.com/pomerium/pomerium/pkg/grpc/config", Version: "v0.34.0"}},
			"v0.0.0", "", "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetVars(t)
			setFromBuildInfo(&debug.BuildInfo{Main: main, Deps: tc.deps, Settings: settings})
			assert.Equal(t, tc.expect, Version)
			assert.Equal(t, tc.expectCommit, GitCommit)
			assert.Equal(t, tc.expectTime, BuildTime())
		})
	}
}

func TestUserAgent(t *testing.T) {
	resetVars(t)
	Version, GitCommit = "v1.0.0", "f4e8e07a53e4dfb3c1559b0f732c721d9ee08bc1"
	assert.Equal(t,
		fmt.Sprintf("pomerium/v1.0.0 (+https://www.pomerium.com; f4e8e07a53e4; %s)", runtime.Version()),
		UserAgent())
}

func TestReleaseVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		expect  string
	}{
		{"v0.34.0", "v0.34.0"},
		{"v0.34.0+dirty", "v0.34.0+dirty"},
		{"v0.34.1-0.20261207193019-f4e8e07a53e4", "v0.34.0"},
		{"v0.34.1-0.20261207193019-f4e8e07a53e4+dirty", "v0.34.0+dirty"},
		{"v0.35.0-rc.1", "v0.35.0-rc.1"},
		{"v0.32.5-rc.1.0.20260401014808-46f024028a04", "v0.32.5-rc.1"},
		{"v0.0.0-20261207193019-f4e8e07a53e4", "v0.0.0"},
		{"v0.0.0", "v0.0.0"},
	} {
		resetVars(t)
		Version = tc.version
		assert.Equal(t, tc.expect, ReleaseVersion(), "Version=%q", tc.version)
	}
}

// A build after a release must not satisfy constraints for the next patch
// release, which its pseudo-version would if compared directly.
func TestReleaseVersionConstraints(t *testing.T) {
	resetVars(t)
	Version = "v0.34.1-0.20261207193019-f4e8e07a53e4"

	isApplicable := func(c *configpb.VersionedConfig_Condition) bool {
		cfg := &configpb.VersionedConfig{Conditions: []*configpb.VersionedConfig_Condition{c}}
		return cfg.IsApplicable(map[string]string{"": ReleaseVersion()})
	}

	assert.True(t, isApplicable(&configpb.VersionedConfig_Condition{AtLeast: new("v0.34.0")}))
	assert.False(t, isApplicable(&configpb.VersionedConfig_Condition{AtLeast: new("v0.34.1")}))
	assert.True(t, isApplicable(&configpb.VersionedConfig_Condition{LessThan: new("v0.34.1")}))
	assert.False(t, isApplicable(&configpb.VersionedConfig_Condition{LessThan: new("v0.34.0")}))
}
