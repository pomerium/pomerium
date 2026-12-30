package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/mod/semver"
)

func TestVersionedConfigIsApplicable(t *testing.T) {
	versions := map[string]string{
		"":    "v0.30.1-dev-12345+abcdef",
		"foo": "v0.1.0",
		"bar": "v0.2.0",
		"baz": "v0.3.0",
	}

	// no conditions
	assert.True(t, (&VersionedConfig{}).IsApplicable(versions))

	// overall version check
	assert.True(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			AtLeast: new("v0.30.0"),
		}},
	}).IsApplicable(versions))
	assert.False(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			AtLeast: new("v0.31.0"),
		}},
	}).IsApplicable(versions))
	assert.False(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			LessThan: new("v0.30.0"),
		}},
	}).IsApplicable(versions))
	assert.True(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			LessThan: new("v0.31.0"),
		}},
	}).IsApplicable(versions))

	// version ranges (both at_least and less_than together)
	assert.False(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			AtLeast:  new("v0.29.0"),
			LessThan: new("v0.30.0"),
		}},
	}).IsApplicable(versions))
	assert.True(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			AtLeast:  new("v0.30.0"),
			LessThan: new("v0.31.0"),
		}},
	}).IsApplicable(versions))
	assert.False(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			AtLeast:  new("v0.31.0"),
			LessThan: new("v0.32.0"),
		}},
	}).IsApplicable(versions))

	// feature component version checks
	assert.True(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			Feature: new("foo"),
			AtLeast: new("v0.1.0"),
		}},
	}).IsApplicable(versions))
	assert.False(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			Feature:  new("bar"),
			LessThan: new("v0.2.0"),
		}},
	}).IsApplicable(versions))

	// unknown feature
	assert.False(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			Feature: new("unknown-feature"),
			AtLeast: new("v0.0.0"),
		}},
	}).IsApplicable(versions))
	assert.True(t, (&VersionedConfig{
		Conditions: []*VersionedConfig_Condition{{
			Feature:  new("unknown-feature"),
			LessThan: new("v0.1.0"),
		}},
	}).IsApplicable(versions))
}

func TestStripPrerelease(t *testing.T) {
	v1 := stripPrerelease("v0.1.0-beta-rc2")
	v2 := stripPrerelease("v0.1.0")
	assert.Equal(t, v1, v2)

	v3 := stripPrerelease("v0.2.0")
	assert.NotEqual(t, v2, v3)
	assert.Negative(t, semver.Compare(v2, v3))

	assert.Equal(t, "v0.54.0", stripPrerelease("v0.54-rc.1"))
	assert.Equal(t, "v1.0.0", stripPrerelease("v1-alpha"))
}

func TestNormalizeSemVer(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"v0.54-rc.1", "v0.54.0-rc.1"},
		{"v1-alpha", "v1.0.0-alpha"},
		{"v0.54+meta", "v0.54.0"},
		{"0.54", "v0.54.0"},
		{"v01.02.03", "v1.2.3"},
		{"0.00.0", "v0.0.0"},
		{"v1.2.3-01a", "v1.2.3-01a"},
		{"v1.2.3.4", ""},
		{"v1..2", ""},
		{"v1.2.3-01", ""},
		{"", ""},
		{"v", ""},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, normalizeSemVer(tc.in), "input=%q", tc.in)
	}
}
