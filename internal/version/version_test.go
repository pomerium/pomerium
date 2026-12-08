package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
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

func TestUserAgent(t *testing.T) {
	resetVars(t)
	Version, GitCommit = "v1.0.0", "f4e8e07a53e4dfb3c1559b0f732c721d9ee08bc1"
	assert.Equal(t,
		fmt.Sprintf("pomerium/v1.0.0 (+https://www.pomerium.com; f4e8e07a53e4; %s)", runtime.Version()),
		UserAgent())
}
