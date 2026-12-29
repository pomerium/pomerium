package urlutil

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEnvoyPathUnescape(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, expect string }{
		{"", ""},
		{"/some/path", "/some/path"},
		{"/a%20b", "/a b"},
		{"/%61dmin", "/admin"},
		{"/%2F%2f", "///"},
		{"/a+b", "/a+b"},
		{"/admin/%zz", "/admin/%zz"},
		{"/admin/%", "/admin/%"},
		{"/admin/users%2", "/admin/users%2"},
		{"/admin/%g1", "/admin/%g1"},
		{"/%%41", "/%A"},
		{"/%25zz", "/%zz"},
		{"/%e2%9c%93", "/✓"},
	} {
		assert.Equal(t, tc.expect, EnvoyPathUnescape(tc.in), "input: %q", tc.in)
		// for any path url.PathUnescape accepts, the result must be the same
		if want, err := url.PathUnescape(tc.in); err == nil {
			assert.Equal(t, want, EnvoyPathUnescape(tc.in), "input: %q", tc.in)
		}
	}
}
