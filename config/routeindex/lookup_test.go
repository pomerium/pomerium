package routeindex_test

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/routeindex"
)

const noMatch = -1

func TestLookup(t *testing.T) {
	type matchTc struct {
		in       string
		routeIdx int
	}
	type testcase struct {
		name            string
		routes          []config.Policy
		expectedMatches []matchTc
	}

	tcs := []testcase{
		{
			name: "empty",
			expectedMatches: []matchTc{
				{
					in:       "https://example.com",
					routeIdx: noMatch,
				},
			},
		},
		{
			name: "host",
			routes: []config.Policy{
				{
					From: "https://a.example.com",
				},
				{
					From: "https://b.example.com",
				},
				{
					From: "https://non-default-port.example.com:1234",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://a.example.com",
					routeIdx: 0,
				},
				{
					in:       "https://b.example.com",
					routeIdx: 1,
				},
				{
					in:       "https://c.example.com",
					routeIdx: noMatch,
				},
				{
					in:       "https://non-default-port.example.com:1234",
					routeIdx: 2,
				},
				{
					in:       "https://non-default-port.example.com",
					routeIdx: noMatch,
				},
			},
		},
		{
			name: "path",
			routes: []config.Policy{
				{
					From: "https://example.com",
					Path: "/foo",
				},
				{
					From:   "https://example.com",
					Prefix: "/bar",
				},
				{
					From:  "https://example.com",
					Regex: ".*/baz",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://example.com/foo",
					routeIdx: 0,
				},
				{
					in:       "https://example.com/foo/something",
					routeIdx: noMatch,
				},
				{
					in:       "https://example.com/bar/something",
					routeIdx: 1,
				},
				{
					in:       "https://example.com/barbaz",
					routeIdx: 1,
				},
				{
					in:       "https://example.com/foo/bar/baz",
					routeIdx: 2,
				},
			},
		},
		{
			name: "wildcard fallthrough",
			routes: []config.Policy{
				{
					From:   "https://non-wildcard.example.com",
					Prefix: "/path-prefix",
				},
				{
					From: "https://*-wildcard.example.com",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://non-wildcard.example.com/path-prefix/foo-bar",
					routeIdx: 0,
				},
				{
					in:       "https://non-wildcard.example.com/non-matching-path",
					routeIdx: noMatch,
				},
				{
					in:       "https://other-wildcard.example.com/some-path",
					routeIdx: 1,
				},
			},
		},
		{
			name: "trailing slash",
			routes: []config.Policy{
				{
					From:   "https://prefix.example.com",
					Prefix: "/",
				},
				{
					From: "https://path.example.com",
					Path: "/",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://prefix.example.com",
					routeIdx: 0,
				},
				{
					in:       "https://prefix.example.com/",
					routeIdx: 0,
				},
				{
					in:       "https://path.example.com",
					routeIdx: 1,
				},
				{
					in:       "https://path.example.com/",
					routeIdx: 1,
				},
			},
		},
		{
			name: "prefix",
			routes: []config.Policy{
				{
					From:   "https://prefix-app.example.com",
					Prefix: "/app",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://prefix-app.example.com/app",
					routeIdx: 0,
				},
				{
					in:       "https://prefix-app.example.com/app/",
					routeIdx: 0,
				},
				{
					in:       "https://prefix-app.example.com",
					routeIdx: noMatch,
				},
			},
		},
		{
			name: "prefix order",
			routes: []config.Policy{
				{
					From:   "https://example.com",
					Prefix: "/admin",
				},
				{
					From: "https://example.com",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://example.com/admin",
					routeIdx: 0,
				},
				{
					in:       "https://example.com/other",
					routeIdx: 1,
				},
			},
		},
		{
			name: "path order",
			routes: []config.Policy{
				{
					From: "https://example.com",
					Path: "/admin",
				},
				{
					From: "https://example.com",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://example.com/admin",
					routeIdx: 0,
				},
			},
		},
		{
			name: "regex order",
			routes: []config.Policy{
				{
					From:  "https://example.com",
					Regex: "^/admin.*",
				},
				{
					From: "https://example.com",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://example.com/admin",
					routeIdx: 0,
				},
			},
		},
		{
			name: "catch-all order",
			routes: []config.Policy{
				{
					From: "https://example.com",
				},
				{
					From:   "https://example.com",
					Prefix: "/admin",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://example.com/admin",
					routeIdx: 0,
				},
			},
		},
		{
			name: "host shadows wildcard",
			routes: []config.Policy{
				{
					From: "https://*.example.com",
				},
				{
					From:   "https://api.example.com",
					Prefix: "/admin",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://api.example.com/admin",
					routeIdx: 1,
				},
				{
					in:       "https://api.example.com/other",
					routeIdx: noMatch,
				},
				{
					in:       "https://other.example.com/other",
					routeIdx: 0,
				},
			},
		},
		{
			name: "wildcard prefix order",
			routes: []config.Policy{
				{
					From:   "https://*.example.com",
					Prefix: "/admin",
				},
				{
					From: "https://*.example.com",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://a.example.com/admin",
					routeIdx: 0,
				},
				{
					in:       "https://a.example.com/other",
					routeIdx: 1,
				},
			},
		},
		{
			name: "nested wildcard",
			routes: []config.Policy{
				{
					From: "https://*.example.com",
				},
				{
					From: "https://*.foo.example.com",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://a.foo.example.com",
					routeIdx: 0,
				},
			},
		},
		{
			name: "nested wildcard order",
			routes: []config.Policy{
				{
					From: "https://*.foo.example.com",
				},
				{
					From: "https://*.example.com",
				},
			},
			expectedMatches: []matchTc{
				{
					in:       "https://a.foo.example.com",
					routeIdx: 0,
				},
				{
					in:       "https://a.example.com",
					routeIdx: 1,
				},
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.routes {
				tc.routes[i].To = config.WeightedURLs{{URL: url.URL{Scheme: "http", Host: "localhost:1234"}}}
			}
			o := config.NewDefaultOptions()
			o.Routes = tc.routes
			require.NoError(t, o.Validate())

			l := routeindex.New(o)

			for _, m := range tc.expectedMatches {
				u, err := url.Parse(m.in)
				require.NoError(t, err)

				got := l.Match(u, routeindex.MatchOptions{})

				if m.routeIdx == noMatch {
					assert.Nil(t, got, m.in)
				} else {
					assert.Same(t, &o.Routes[m.routeIdx], got, m.in)
				}
			}
		})
	}
}
