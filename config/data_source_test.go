package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/policy/parser"
)

func TestDataSources(t *testing.T) {
	t.Parallel()

	src := NewDefaultOptions()
	src.DataSources = []DataSource{
		{Name: "hr", RecordType: "example.com/hr", ForeignKey: "user.id", Schema: map[string]string{"level": "int"}},
		{Name: "fleet", Connector: "fleetdm"},
	}
	dst := NewDefaultOptions()
	dst.ApplySettings(t.Context(), nil, src.ToProto().Settings)
	require.Equal(t, src.DataSources, dst.DataSources)
	_, err := NewPolicyCompiler(dst.DataSources)
	require.NoError(t, err)

	for want, bad := range map[string]DataSource{
		"unknown connector":        {Name: "x", Connector: "nope"},
		"unknown type":             {Name: "x", RecordType: "example.com/x", ForeignKey: "user.id", Schema: map[string]string{"a": "strnig"}},
		"invalid data source name": {Name: "X-1", RecordType: "example.com/x", ForeignKey: "user.id"},
		"does not name a text":     {Name: "x", RecordType: "example.com/x", ForeignKey: "request.IP"},
		"record_type is required":  {Name: "x", ForeignKey: "user.id"},
	} {
		_, err := NewPolicyCompiler([]DataSource{bad})
		assert.ErrorContains(t, err, want)
	}
}

func TestCELPolicyToProto(t *testing.T) {
	t.Parallel()

	ppl, err := parser.ParseYAML(strings.NewReader(`deny: user.email == "a@example.com"`))
	require.NoError(t, err)
	o := NewDefaultOptions()
	o.Policies = []Policy{{From: "https://a.example.com", To: mustParseWeightedURLs(t, "https://b.example.com"), Policy: &PPLPolicy{Policy: ppl}}}
	assert.Len(t, o.ToProto().GetRoutes()[0].GetPplPolicies(), 1)
}
