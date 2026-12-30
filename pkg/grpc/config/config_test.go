package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoregistry"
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

func TestParseSemVer(t *testing.T) {
	v1 := parseSemVer("v0.1.0-beta-rc2")
	v2 := parseSemVer("v0.1.0")
	assert.Equal(t, v1, v2)

	v3 := parseSemVer("v0.2.0")
	assert.NotEqual(t, v2, v3)
	assert.True(t, v2.LessThan(v3))
}

// TestConfigProtoDescriptor verifies that config.proto registers in the global
// protobuf registry without pulling in the weak OpenAPI annotations dependency.
func TestConfigProtoDescriptor(t *testing.T) {
	fd, err := protoregistry.GlobalFiles.FindFileByPath("config.proto")
	require.NoError(t, err)
	assert.Equal(t, File_config_proto, fd)

	_, err = protoregistry.GlobalFiles.FindFileByPath("openapiv3/annotations.proto")
	assert.ErrorIs(t, err, protoregistry.NotFound)
}
