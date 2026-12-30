package authorize

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMostAcceptableMediaType(t *testing.T) {
	t.Parallel()

	candidates := []string{"text/html", "application/json", "text/plain"}

	tests := []struct {
		name   string
		header string
		want   string
	}{
		{
			name:   "empty",
			header: "",
			want:   "",
		},
		{
			name:   "exact html",
			header: "text/html",
			want:   "text/html",
		},
		{
			name:   "exact json",
			header: "application/json",
			want:   "application/json",
		},
		{
			name:   "browser accept header",
			header: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			want:   "text/html",
		},
		{
			name:   "q factor prefers json over html",
			header: "text/html;q=0.5, application/json;q=0.9",
			want:   "application/json",
		},
		{
			name:   "specificity beats wildcard",
			header: "*/*, application/json",
			want:   "application/json",
		},
		{
			name:   "wildcard picks first candidate",
			header: "*/*",
			want:   "text/html",
		},
		{
			name:   "type wildcard",
			header: "application/*",
			want:   "application/json",
		},
		{
			name:   "q zero excludes type",
			header: "text/html;q=0, application/json;q=0.8",
			want:   "application/json",
		},
		{
			name:   "q greater than one",
			header: "application/json;q=1.5",
			want:   "",
		},
		{
			name:   "q NaN",
			header: "application/json;q=NaN",
			want:   "",
		},
		{
			name:   "invalid media type",
			header: "not-a-media-type",
			want:   "",
		},
		{
			name:   "wildcard type with concrete subtype",
			header: "*/json",
			want:   "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, mostAcceptableMediaType(tc.header, candidates))
		})
	}
}
