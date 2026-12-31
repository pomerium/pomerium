package spectest

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingTB struct {
	testing.TB
	attrs, errors []string
}

func (r *recordingTB) Helper()                {}
func (r *recordingTB) Logf(string, ...any)    {}
func (r *recordingTB) Attr(key, value string) { r.attrs = append(r.attrs, key+" "+value) }
func (r *recordingTB) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func TestDeviates(t *testing.T) {
	t.Parallel()

	const r Requirement = "Name https://example.com"
	for _, tc := range []struct {
		name   string
		check  func(t require.TestingT)
		attrs  []string
		errors []string
	}{
		{
			name:  "assert fails",
			check: func(t require.TestingT) { assert.True(t, false) },
			attrs: []string{"deviates Name https://example.com no ticket: why"},
		},
		{
			name: "require fails",
			check: func(t require.TestingT) {
				require.True(t, false)
				panic("require returned")
			},
			attrs: []string{"deviates Name https://example.com no ticket: why"},
		},
		{
			name:   "check holds",
			check:  func(t require.TestingT) { require.True(t, true) },
			attrs:  []string{"deviates Name https://example.com no ticket: why"},
			errors: []string{"Name is met now: replace spectest.Deviates with spectest.Covers"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tb := &recordingTB{TB: t}
			Deviates(tb, r, "", "why", tc.check)
			assert.Equal(t, tc.attrs, tb.attrs)
			assert.Equal(t, tc.errors, tb.errors)
		})
	}

	assert.PanicsWithValue(t, "bug", func() {
		Deviates(&recordingTB{TB: t}, r, "", "why", func(require.TestingT) { panic("bug") })
	})
}
