package spectest

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCited(t *testing.T) {
	t.Parallel()

	cited, err := Cited(fstest.MapFS{
		"a_test.go": {Data: []byte(`package a

import (
	"example.com/other/rfc3"
	"example.com/spec/rfc1"
	two "example.com/spec/rfc2"
)

func TestA(t *testing.T) {
	spectest.Covers(t, rfc1.One)
	t.Run("sub test", func(t *testing.T) {
		spectest.Deviates(t, two.Two, "", "why", nil)
		t.Run(tc.name, func(t *testing.T) {
			t.Run("inner", func(t *testing.T) { spectest.Covers(t, rfc1.One) })
		})
	})
	spectest.Covers(t, rfc3.Three)
	assert.Equal(t, rfc1.Four, "") // spectest.Covers(t, rfc1.Five)
}

func TestTable(t *testing.T) {
	spectest.Covers(t, rfc1.Eight, two.Eight)
	for _, tc := range []struct {
		name   string
		covers []spectest.Requirement
	}{
		{name: "row one", covers: []spectest.Requirement{rfc1.Nine, two.Nine}},
		{name: "row two"},
	} {
		t.Run(tc.name, func(t *testing.T) { spectest.Covers(t, tc.covers...) })
	}
}
`)},
		"b/b_test.go": {Data: []byte("package b\n\nimport \"example.com/spec/rfc1\"\n\nfunc TestB(t *testing.T) { spectest.RecordDeviation(t, rfc1.Six, \"ENG-1\", \"why\") }\n")},
		"a.go":        {Data: []byte("package a\n\nimport \"example.com/spec/rfc1\"\n\nfunc g() { spectest.Covers(t, rfc1.Seven) }\n")},
	}, "example.com/spec")
	require.NoError(t, err)
	assert.Equal(t, map[string][]Citation{
		"rfc1.One":   {{File: "a_test.go", Line: 10, Test: "TestA"}, {File: "a_test.go", Line: 14, Test: "TestA/sub_test"}},
		"rfc2.Two":   {{File: "a_test.go", Line: 12, Test: "TestA/sub_test", Deviation: "why"}},
		"rfc1.Eight": {{File: "a_test.go", Line: 22, Test: "TestTable"}},
		"rfc2.Eight": {{File: "a_test.go", Line: 22, Test: "TestTable"}},
		"rfc1.Nine":  {{File: "a_test.go", Line: 27, Test: "TestTable/row_one"}},
		"rfc2.Nine":  {{File: "a_test.go", Line: 27, Test: "TestTable/row_one"}},
		"rfc1.Six":   {{File: "b/b_test.go", Line: 5, Test: "TestB", Deviation: "why", Ticket: "ENG-1"}},
	}, cited)

	_, err = Cited(fstest.MapFS{
		"a_test.go": {Data: []byte("package a\n\nimport \"example.com/spec/rfc1\"\n\nfunc f() { spectest.RecordDeviation(t, rfc1.One, \"\", why) }\n")},
	}, "example.com/spec")
	assert.EqualError(t, err, "a_test.go:5:12: the ticket and the reason must be string literals")
}
