package oidcbridge

import (
	"crypto/sha256"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/nullable"
)

func setupClientLookup(t *testing.T, c *ClientLookup, routes []config.Policy) {
	t.Helper()
	// We need to call Validate() to ensure that path regex matching works
	// correctly, as it sets some internal state. However this also requires
	// that each route has a valid 'To' setting. Setting this here lets the
	// test cases feature only the relevant details for each test case.
	for i := range routes {
		routes[i].To = config.WeightedURLs{{URL: url.URL{Scheme: "http", Host: "localhost:1234"}}}
	}
	o := config.NewDefaultOptions()
	o.Routes = routes
	require.NoError(t, o.Validate())

	c.buildForConfig(o)
}

const (
	errLookupNotFound        = "unknown client_id"
	errLookupInvalidRedirect = "does not match allowed redirect_uris"
)

func TestClientLookup(t *testing.T) {
	type testcase struct {
		name         string
		clientID     string
		redirectURI  nullable.Value[string]
		clientSecret nullable.Value[string]

		expectErr         string
		expectRedirectURI string
	}

	type tcGroup struct {
		name   string
		routes []config.Policy

		testcases []testcase
	}

	for _, tcGroup := range []tcGroup{
		// Lookup should return client info only for a route with the OIDCBridge
		// option set.
		{
			name: "simple",
			routes: []config.Policy{
				{
					From: "https://enabled.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{
						ClientSecret: nullable.From("secret"),
					}),
				},
				{
					From: "https://not-enabled.example.com",
				},
				{
					From: "https://non-default-port.example.com:1234",
					OidcBridge: nullable.From(config.OIDCBridge{
						ClientSecret: nullable.From("non-default-port-secret"),
					}),
				},
			},
			testcases: []testcase{
				{
					name:         "enabled",
					clientID:     "https://enabled.example.com",
					clientSecret: nullable.From("secret"),
				},
				{
					name:      "not enabled",
					clientID:  "https://not-enabled.example.com",
					expectErr: errLookupNotFound,
				},
				{
					name:         "port matching 1",
					clientID:     "https://non-default-port.example.com:1234",
					clientSecret: nullable.From("non-default-port-secret"),
				},
				{
					name:      "port matching 2",
					clientID:  "https://non-default-port.example.com",
					expectErr: errLookupNotFound,
				},
				{
					name:      "port matching 3",
					clientID:  "https://non-default-port.example.com",
					expectErr: errLookupNotFound,
				},
			},
		},
		// Route path matching options must be satisfied.

		{
			name: "path",
			routes: []config.Policy{
				{
					From: "https://example.com",
					Path: "/foo",
					OidcBridge: nullable.From(config.OIDCBridge{
						ClientSecret: nullable.From("foo"),
					}),
				},
				{
					From:   "https://example.com",
					Prefix: "/bar",
					OidcBridge: nullable.From(config.OIDCBridge{
						ClientSecret: nullable.From("bar"),
					}),
				},
				{
					From:  "https://example.com",
					Regex: ".*/baz",
					OidcBridge: nullable.From(config.OIDCBridge{
						ClientSecret: nullable.From("baz"),
					}),
				},
			},
			testcases: []testcase{
				{
					name:         "match",
					clientID:     "https://example.com/foo",
					clientSecret: nullable.From("foo"),
				},
				{
					name:      "mismatch",
					clientID:  "https://example.com/foo/something",
					expectErr: errLookupNotFound,
				},
				{
					name:         "prefix match",
					clientID:     "https://example.com/bar/something",
					clientSecret: nullable.From("bar"),
				},
				{
					name:         "prefix partial segment",
					clientID:     "https://example.com/barbaz",
					clientSecret: nullable.From("bar"),
				},
				{
					name:         "regix match",
					clientID:     "https://example.com/foo/bar/baz",
					clientSecret: nullable.From("baz"),
				},
			},
		},
		// Lookup should not fall through to the wildcard routes if a non-wildcard
		// route host matches.
		{
			name: "wildcard fallthrough",
			routes: []config.Policy{
				{
					From:   "https://non-wildcard.example.com",
					Prefix: "/path-prefix",
					OidcBridge: nullable.From(config.OIDCBridge{
						ClientSecret: nullable.From("non-wildcard"),
					}),
				},
				{
					From: "https://*-wildcard.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{
						ClientSecret: nullable.From("wildcard"),
					}),
				},
			},
			testcases: []testcase{
				{
					name:         "non-wildcard match",
					clientID:     "https://non-wildcard.example.com/path-prefix/foo-bar",
					clientSecret: nullable.From("non-wildcard"),
				},
				{
					name:      "no wildcard fallthrough",
					clientID:  "https://non-wildcard.example.com/non-matching-path",
					expectErr: errLookupNotFound,
				},
				{
					name:         "valid wildcard",
					clientID:     "https://other-wildcard.example.com/some-path",
					clientSecret: nullable.From("wildcard"),
				},
			},
		},
		// When configured, OIDC bridge should strictly validated against the redirect_uri allow list.
		{
			name: "strict redirect",
			routes: []config.Policy{
				{
					From:   "https://strict.example.com",
					Prefix: "/nested/foo",
					OidcBridge: nullable.From(config.OIDCBridge{
						RedirectURIs: nullable.From([]string{
							"https://strict.example.com/nested/foo/oauth/callback",
							"https://strict.example.com/oauth/callback",
							"https://foo.com/oauth/callback",
							"https://strict.example.com/oauth/callback?source=login",
						}),
						ClientSecret: nullable.From("foo"),
					}),
				},
			},
			testcases: []testcase{
				{
					name:        "query param",
					clientID:    "https://strict.example.com/nested/foo",
					redirectURI: nullable.From("https://strict.example.com/oauth/callback?source=login"),
				},
				{
					name:        "nested path",
					clientID:    "https://strict.example.com/nested/foo",
					redirectURI: nullable.From("https://strict.example.com/nested/foo/oauth/callback"),
				},
				{
					name:        "non-nested path",
					clientID:    "https://strict.example.com/nested/foo",
					redirectURI: nullable.From("https://strict.example.com/oauth/callback"),
				},
				{
					name:        "other host",
					clientID:    "https://strict.example.com/nested/foo",
					redirectURI: nullable.From("https://foo.com/oauth/callback"),
				},
				{
					name:        "invalid",
					clientID:    "https://strict.example.com/nested/foo",
					redirectURI: nullable.From("https://strict.example.com/nested/foo/auth/callback"),
					expectErr:   errLookupInvalidRedirect,
				},
			},
		},
		// Kubernetes ingress objects have pathPrefix set by default
		// These are testcases for those types of edgecases.
		{
			name: "trailing slash",
			routes: []config.Policy{
				{
					From:   "https://prefix.example.com",
					Prefix: "/",
					OidcBridge: nullable.From(config.OIDCBridge{
						ClientSecret: nullable.From("prefix"),
					}),
				},
			},
			testcases: []testcase{
				{
					name:         "client id without trailing slash",
					clientID:     "https://prefix.example.com",
					clientSecret: nullable.From("prefix"),
				},
				{
					name:         "client id with trailing slash",
					clientID:     "https://prefix.example.com/",
					clientSecret: nullable.From("prefix"),
				},
			},
		},
		// In the same vein, path prefix edgecases
		{
			name: "path prefix edgecases",
			routes: []config.Policy{
				{
					From:   "https://prefix-app.example.com",
					Prefix: "/app",
					OidcBridge: nullable.From(config.OIDCBridge{
						ClientSecret: nullable.From("prefix-app"),
					}),
				},
				{
					From: "https://callback.example.com",
					Path: "/",
					OidcBridge: nullable.From(config.OIDCBridge{
						RedirectURIs: nullable.From([]string{
							"https://callback.example.com/oauth2/callback",
						}),
						ClientSecret: nullable.From("callback"),
					}),
				},
				{
					From: "https://callback-app.example.com",
					Path: "/app",
					OidcBridge: nullable.From(config.OIDCBridge{
						RedirectURIs: nullable.From([]string{
							"https://callback-app.example.com/app/oauth2/callback",
						}),
						ClientSecret: nullable.From("callback-app"),
					}),
				},
			},
			testcases: []testcase{
				{
					name:        "app prefix",
					clientID:    "https://prefix-app.example.com/app",
					redirectURI: nullable.From("https://prefix-app.example.com/app/oauth2/callback"),
				},
				{
					name:        "app prefix trailing slash",
					clientID:    "https://prefix-app.example.com/app/",
					redirectURI: nullable.From("https://prefix-app.example.com/app/oauth2/callback"),
				},
				{
					name:      "app prefix empty path",
					clientID:  "https://prefix-app.example.com",
					expectErr: errLookupNotFound,
				},
				{
					name:        "redirect_uri trailing slash",
					clientID:    "https://callback.example.com/",
					redirectURI: nullable.From("https://callback.example.com/oauth2/callback"),
				},
				{
					name:        "redirect_uri path prefix match",
					clientID:    "https://callback-app.example.com/app",
					redirectURI: nullable.From("https://callback-app.example.com/app/oauth2/callback"),
				},
				{
					name:        "invalid match redirect_uri",
					clientID:    "https://callback-app.example.com/app",
					redirectURI: nullable.From("https://callback-app.example.com/app/callback"),
					expectErr:   errLookupInvalidRedirect,
				},
			},
		},
		// Route order matters
		{
			name: "disabled prefix",
			routes: []config.Policy{
				{
					From:   "https://example.com",
					Prefix: "/admin",
					OidcBridge: nullable.From(config.OIDCBridge{
						Enabled: nullable.From(false),
					}),
				},
				{
					From:       "https://example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
			testcases: []testcase{
				{
					name:        "admin",
					clientID:    "https://example.com/admin",
					redirectURI: nullable.From("https://example.com/admin/callback"),
					expectErr:   errLookupNotFound,
				},
			},
		},
		{
			name: "disabled path",
			routes: []config.Policy{
				{
					From: "https://example.com",
					Path: "/admin",
					OidcBridge: nullable.From(config.OIDCBridge{
						Enabled: nullable.From(false),
					}),
				},
				{
					From:       "https://example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
			testcases: []testcase{
				{
					name:        "admin",
					clientID:    "https://example.com/admin",
					redirectURI: nullable.From("https://example.com/admin/callback"),
					expectErr:   errLookupNotFound,
				},
			},
		},
		{
			name: "disabled regex",
			routes: []config.Policy{
				{
					From:  "https://example.com",
					Regex: "^/admin.*",
					OidcBridge: nullable.From(config.OIDCBridge{
						Enabled: nullable.From(false),
					}),
				},
				{
					From:       "https://example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
			testcases: []testcase{
				{
					name:        "admin",
					clientID:    "https://example.com/admin",
					redirectURI: nullable.From("https://example.com/admin/callback"),
					expectErr:   errLookupNotFound,
				},
			},
		},
		{
			name: "enabled catch-all",
			routes: []config.Policy{
				{
					From:       "https://example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
				{
					From:   "https://example.com",
					Prefix: "/admin",
					OidcBridge: nullable.From(config.OIDCBridge{
						Enabled: nullable.From(false),
					}),
				},
			},
			testcases: []testcase{
				{
					name:        "admin",
					clientID:    "https://example.com/admin",
					redirectURI: nullable.From("https://example.com/admin/callback"),
				},
			},
		},
		{
			name: "unset prefix",
			routes: []config.Policy{
				{
					From:   "https://example.com",
					Prefix: "/admin",
				},
				{
					From:       "https://example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
			testcases: []testcase{
				{
					name:        "admin",
					clientID:    "https://example.com/admin",
					redirectURI: nullable.From("https://example.com/admin/callback"),
					expectErr:   errLookupNotFound,
				},
				{
					name:        "other",
					clientID:    "https://example.com/other",
					redirectURI: nullable.From("https://example.com/other/callback"),
				},
			},
		},
		{
			name: "disabled host",
			routes: []config.Policy{
				{
					From:       "https://*.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
				{
					From:   "https://api.example.com",
					Prefix: "/admin",
					OidcBridge: nullable.From(config.OIDCBridge{
						Enabled: nullable.From(false),
					}),
				},
			},
			testcases: []testcase{
				{
					name:        "other",
					clientID:    "https://api.example.com/other",
					redirectURI: nullable.From("https://api.example.com/other/callback"),
					expectErr:   errLookupNotFound,
				},
			},
		},
		{
			name: "unset host",
			routes: []config.Policy{
				{
					From:       "https://*.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
				{
					From: "https://api.example.com",
				},
			},
			testcases: []testcase{
				{
					name:        "exact",
					clientID:    "https://api.example.com",
					redirectURI: nullable.From("https://api.example.com/callback"),
					expectErr:   errLookupNotFound,
				},
				{
					name:        "wildcard",
					clientID:    "https://other.example.com",
					redirectURI: nullable.From("https://other.example.com/callback"),
				},
			},
		},
		// Wildcard route order matters
		{
			name: "disabled wildcard prefix",
			routes: []config.Policy{
				{
					From:   "https://*.example.com",
					Prefix: "/admin",
					OidcBridge: nullable.From(config.OIDCBridge{
						Enabled: nullable.From(false),
					}),
				},
				{
					From:       "https://*.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
			testcases: []testcase{
				{
					name:        "admin",
					clientID:    "https://a.example.com/admin",
					redirectURI: nullable.From("https://a.example.com/admin/callback"),
					expectErr:   errLookupNotFound,
				},
			},
		},
		// First matching wildcard takes precedence even on a subdomain
		{
			name: "nested wildcard",
			routes: []config.Policy{
				{
					From:       "https://*.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
				{
					From: "https://*.foo.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{
						Enabled: nullable.From(false),
					}),
				},
			},
			testcases: []testcase{
				{
					name:        "subdomain",
					clientID:    "https://a.foo.example.com",
					redirectURI: nullable.From("https://a.foo.example.com/callback"),
				},
			},
		},
		{
			name: "disabled nested wildcard",
			routes: []config.Policy{
				{
					From: "https://*.foo.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{
						Enabled: nullable.From(false),
					}),
				},
				{
					From:       "https://*.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
			testcases: []testcase{
				{
					name:        "subdomain",
					clientID:    "https://a.foo.example.com",
					redirectURI: nullable.From("https://a.foo.example.com/callback"),
					expectErr:   errLookupNotFound,
				},
				{
					name:        "other",
					clientID:    "https://a.example.com",
					redirectURI: nullable.From("https://a.example.com/callback"),
				},
			},
		},
	} {
		var c ClientLookup
		setupClientLookup(t, &c, tcGroup.routes)

		for _, tc := range tcGroup.testcases {
			t.Run(tcGroup.name+" "+tc.name, func(t *testing.T) {
				redirectURI := tc.clientID
				if tc.redirectURI.IsSet {
					redirectURI = tc.redirectURI.Value
				}
				info, err := c.Lookup(tc.clientID, redirectURI)

				if tc.expectErr != "" {
					assert.Nil(t, info)
					assert.ErrorContains(t, err, tc.expectErr)
					return
				}
				if assert.NotNil(t, info) {
					assert.Equal(t, info.ID, tc.clientID)
					assert.Equal(t, info.RedirectURI, redirectURI)
					if !tc.clientSecret.IsSet {
						return
					}
					hash := sha256.Sum256([]byte(tc.clientSecret.Value))
					assert.Equal(t, hash[:], info.SecretHash)
				}
			})
		}
	}
}

func TestClientLookup_ValidatesRedirectURI(t *testing.T) {
	var c ClientLookup
	setupClientLookup(t, &c, []config.Policy{
		{
			From:       "https://regular.example.com",
			OidcBridge: nullable.From(config.OIDCBridge{}),
		},
		{
			From:       "https://path-options.example.com",
			Prefix:     "/path-prefix",
			OidcBridge: nullable.From(config.OIDCBridge{}),
		},
		{
			From:       "https://path-options.example.com",
			Path:       "/exact-path",
			OidcBridge: nullable.From(config.OIDCBridge{}),
		},
		{
			From:       "https://path-options.example.com",
			Regex:      "/foo|/bar",
			OidcBridge: nullable.From(config.OIDCBridge{}),
		},
		{
			From:       "https://*-wildcard.example.com",
			OidcBridge: nullable.From(config.OIDCBridge{}),
		},
		{
			From:       "https://non-default-port.example.com:8200",
			OidcBridge: nullable.From(config.OIDCBridge{}),
		},
	})

	assertValid := func(t *testing.T, clientID, redirectURI string) {
		t.Helper()
		_, err := c.Lookup(clientID, redirectURI)
		assert.NoError(t, err)
	}
	assertNotValid := func(t *testing.T, clientID, redirectURI string) {
		t.Helper()
		_, err := c.Lookup(clientID, redirectURI)
		assert.Error(t, err)
	}

	// The host must always match.
	assertNotValid(t, "https://regular.example.com", "https://other.example.com")
	assertNotValid(t, "https://regular.example.com:1234", "https://regular.example.com")
	assertNotValid(t, "https://regular.example.com", "https://regular.example.com:1234")
	assertNotValid(t, "https://foo-wildcard.example.com", "https://bar-wildcard.example.com")

	// The port should match strictly as well. (Note this is more conservative
	// than the default Pomerium route port matching behavior.)
	assertNotValid(t, "https://regular.example.com", "https://regular.example.com:443")
	assertNotValid(t, "https://regular.example.com:443", "https://regular.example.com")
	assertNotValid(t, "https://non-default-port.example.com:8200", "https://non-default-port.example.com")
	assertNotValid(t, "https://non-default-port.example.com", "https://non-default-port.example.com:8200")

	// For routes without path options (whether wildcard or non-wildcard), the
	// redirect_uri can be any child of the client_id.
	assertValid(t, "https://regular.example.com", "https://regular.example.com")
	assertValid(t, "https://regular.example.com", "https://regular.example.com/oidc/callback")
	assertValid(t, "https://regular.example.com/app-1", "https://regular.example.com/app-1")
	assertValid(t, "https://regular.example.com/app-1", "https://regular.example.com/app-1/callback")
	assertNotValid(t, "https://regular.example.com/app-1", "https://regular.example.com/app-2")
	assertNotValid(t, "https://regular.example.com/app-1", "https://regular.example.com/app-123")
	assertNotValid(t, "https://regular.example.com/app/something", "https://regular.example.com/app")
	assertValid(t, "https://foo-wildcard.example.com", "https://foo-wildcard.example.com/callback")
	assertValid(t, "https://bar-wildcard.example.com", "https://bar-wildcard.example.com/callback")

	// The client_id can end in a '/' character so as long as the redirect_uri
	// has a matching '/' (just be consistent).
	assertValid(t, "https://regular.example.com/", "https://regular.example.com/")
	assertValid(t, "https://regular.example.com/", "https://regular.example.com/oidc/callback")
	assertValid(t, "https://regular.example.com/app-1/", "https://regular.example.com/app-1/")
	assertValid(t, "https://regular.example.com/app-1/", "https://regular.example.com/app-1/callback")
	assertNotValid(t, "https://regular.example.com/", "https://regular.example.com")
	assertNotValid(t, "https://regular.example.com/app-1/", "https://regular.example.com/app-1")

	// Any route path matching options must be met by both URLs.
	assertValid(t, "https://path-options.example.com/exact-path", "https://path-options.example.com/exact-path")
	assertNotValid(t, "https://path-options.example.com/exact-path", "https://path-options.example.com/exact")
	assertNotValid(t, "https://path-options.example.com/exact-path", "https://path-options.example.com/exact-path/callback")
	assertValid(t, "https://path-options.example.com/path-prefix", "https://path-options.example.com/path-prefix")
	assertValid(t, "https://path-options.example.com/path-prefix", "https://path-options.example.com/path-prefix/callback")
	assertValid(t, "https://path-options.example.com/foo", "https://path-options.example.com/foo")
	assertNotValid(t, "https://path-options.example.com/foo", "https://path-options.example.com/foo/callback")
	assertNotValid(t, "https://path-options.example.com/foo", "https://path-options.example.com/bar")
	assertValid(t, "https://path-options.example.com/bar", "https://path-options.example.com/bar")
	assertNotValid(t, "https://path-options.example.com/bar", "https://path-options.example.com/foo")

	// Both the client_id and redirect_uri must be valid URLs.
	_, err := c.Lookup("foobar", "foobar")
	assert.ErrorContains(t, err, "invalid client_id")
	_, err = c.Lookup("https://regular.example.com", "https://regular.example.com/?param")
	assert.NoError(t, err)
	_, err = c.Lookup("https://regular.example.com?param", "https://regular.example.com/")
	assert.ErrorContains(t, err, "invalid client_id")
}

func TestParseURL(t *testing.T) {
	okCases := []string{
		"https://foo.example.com",
		"https://foo.example.com/",
		"https://foo.example.com/bar",
		"https://foo.example.com/bar/",
		"https://foo.example.com:1234/bar/",
		"https://foo.example.com?bar",
		"https://foo.example.com/bar?baz=qux",
	}
	for _, url := range okCases {
		t.Run("ok", func(t *testing.T) {
			_, err := parseURL(url)
			assert.NoError(t, err)
		})
	}

	errorCases := []struct {
		url      string
		errorMsg string
	}{
		{"http://example.com", `URL scheme must be "https"`},
		{"https://example.com#baz", "URL must not contain a fragment"},
		{"https://user@example.com", "URL must not contain a username or password"},
		{"https://user:pass@example.com", "URL must not contain a username or password"},
		{"https://example\x00.com", "invalid control character"},
		{"https://*-example.com", "invalid URL hostname"},
		{"https://underscore_in_host.com", "invalid URL hostname"},
		{"https://[2001:db8::1]:1234/", "invalid URL hostname"},
	}
	for _, c := range errorCases {
		t.Run("error", func(t *testing.T) {
			_, err := parseURL(c.url)
			assert.ErrorContains(t, err, c.errorMsg)
		})
	}
}

func TestValidateClientIDURL(t *testing.T) {
	okCases := []string{
		"https://foo.example.com",
		"https://foo.example.com/",
		"https://foo.example.com/bar",
		"https://foo.example.com/bar/",
		"https://foo.example.com:1234/bar/",
	}
	for _, url := range okCases {
		t.Run("ok", func(t *testing.T) {
			u, err := parseURL(url)
			require.NoError(t, err)
			assert.NoError(t, validateClientIDURL(u))
		})
	}

	errorCases := []struct {
		url      string
		errorMsg string
	}{
		{"https://example.com?bar", "invalid URL path"},
		{"https://example.com/foo?", "invalid URL path"},
		{"https://example.com//", "invalid URL path"},
		{"https://example.com/../relative/path", "invalid URL path"},
		{"https://example.com/extra/./path", "invalid URL path"},
		{"https://example.com/double//slash", "invalid URL path"},
	}
	for _, c := range errorCases {
		t.Run("error", func(t *testing.T) {
			u, err := parseURL(c.url)
			require.NoError(t, err)
			assert.ErrorContains(t, validateClientIDURL(u), c.errorMsg)
		})
	}
}

func TestDefaultRedirectAfterProtoRoundTrip(t *testing.T) {
	o := exampleConfig()
	pb, err := o.Routes[0].ToProto()
	require.NoError(t, err)
	p, err := config.NewPolicyFromProto(pb)
	require.NoError(t, err)
	o.Routes = []config.Policy{*p}
	var c ClientLookup
	c.buildForConfig(o)
	_, err = c.Lookup(
		"https://pkce.example.com",
		"https://pkce.example.com/callback",
	)
	// default redirect should fallback to subpaths.
	require.NoError(t, err)
}

func TestClientLookupWildcardPrecedence(t *testing.T) {
	t.Parallel()
	globalEnabled := config.NewDefaultOptions()
	globalEnabled.OidcBridge = nullable.From(config.OIDCBridge{})
	globalDisabled := config.NewDefaultOptions()
	for _, o := range []*config.Options{
		globalEnabled,
		globalDisabled,
	} {
		upstream := config.WeightedURLs{{URL: url.URL{Scheme: "http", Host: "localhost:1234"}}}

		// this if-else branches tests that the wildcard inherits global
		// and in the non global enabled test, we want to make sure explicitly enabled on wildcard
		// doesn't mess with explicit opt-outs.
		if o.OidcBridge.IsSet {
			o.Routes = append(o.Routes, config.Policy{
				From: "https://*.example.com",
				To:   upstream,
			})
		} else {
			o.Routes = append(o.Routes, config.Policy{
				From:       "https://*.example.com",
				To:         upstream,
				OidcBridge: nullable.From(config.OIDCBridge{}),
			})
		}

		o.Routes = append(o.Routes, []config.Policy{
			{
				From: "https://disabled.example.com",
				To:   upstream,
				OidcBridge: nullable.From(config.OIDCBridge{
					Enabled: nullable.From(false),
				}),
			},
			{
				From: "https://*.foo.com",
				To:   upstream,
				OidcBridge: nullable.From(config.OIDCBridge{
					Enabled: nullable.From(false),
				}),
			},
			{
				From:       "https://enabled.foo.com",
				To:         upstream,
				OidcBridge: nullable.From(config.OIDCBridge{}),
			},
		}...)
		require.NoError(t, o.Validate())

		var c ClientLookup
		c.buildForConfig(o)

		disabledButHasWildcard, err := c.Lookup("https://disabled.example.com", "https://disabled.example.com/callback")
		assert.Nil(t, disabledButHasWildcard, "explicit opt-out should override *.example.com (global=%v)", o.OidcBridge.IsSet)
		assert.ErrorContains(t, err, "unknown client_id", "explicit opt-out should override *.example.com (global=%v)", o.OidcBridge.IsSet)

		shouldHaveWildcard, err := c.Lookup("https://something.example.com", "https://something.example.com/callback")
		assert.NoError(t, err, "*.example.com should be enabled (global=%v)", o.OidcBridge.IsSet)
		assert.NotNil(t, shouldHaveWildcard, "*.example.com should be enabled (global=%v)", o.OidcBridge.IsSet)

		wildcardDisabledButExplicit, err := c.Lookup("https://enabled.foo.com", "https://enabled.foo.com/callback")
		assert.NoError(t, err, "explicit opt-in should override disabled *.foo.com (global=%v)", o.OidcBridge.IsSet)
		assert.NotNil(t, wildcardDisabledButExplicit, "explicit opt-in should override disabled *.foo.com (global=%v)", o.OidcBridge.IsSet)

		wildcardDisabled, err := c.Lookup("https://foo.com", "https://foo.com/callback")
		assert.Nil(t, wildcardDisabled, "disabled *.foo.com should not register a client (global=%v)", o.OidcBridge.IsSet)
		assert.ErrorContains(t, err, "unknown client_id", "disabled *.foo.com should not register a client (global=%v)", o.OidcBridge.IsSet)
	}
}

func TestClientLookupEmpty(t *testing.T) {
	t.Parallel()

	upstream := config.WeightedURLs{{URL: url.URL{Scheme: "http", Host: "localhost:1234"}}}

	type testcase struct {
		name   string
		routes []config.Policy
	}

	empty := []testcase{
		{
			name:   "no routes",
			routes: []config.Policy{},
		},
		{
			name: "unset",
			routes: []config.Policy{
				{
					From: "https://example.com",
				},
			},
		},
		{
			name: "disabled",
			routes: []config.Policy{
				{
					From:       "https://example.com",
					OidcBridge: nullable.From(config.OIDCBridge{Enabled: nullable.From(false)}),
				},
			},
		},
	}
	for _, tc := range empty {
		t.Run(tc.name, func(t *testing.T) {
			var c ClientLookup
			setupClientLookup(t, &c, tc.routes)
			assert.True(t, c.Empty())
		})
	}

	nonEmpty := []testcase{
		{
			name: "enabled",
			routes: []config.Policy{
				{
					From:       "https://example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
		},
		{
			name: "wildcard enabled",
			routes: []config.Policy{
				{
					From:       "https://*.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
		},
		{
			name: "mixed",
			routes: []config.Policy{
				{
					From:       "https://disabled.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{Enabled: nullable.From(false)}),
				},
				{
					From: "https://unset.example.com",
				},
				{
					From:       "https://enabled.example.com",
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
		},
	}
	for _, tc := range nonEmpty {
		t.Run(tc.name, func(t *testing.T) {
			var c ClientLookup
			setupClientLookup(t, &c, tc.routes)
			assert.False(t, c.Empty())
		})
	}

	type globalTestcase struct {
		name   string
		global *config.OIDCBridge
		routes []config.Policy
	}

	globalEmpty := []globalTestcase{
		{
			name:   "global disabled",
			global: &config.OIDCBridge{Enabled: nullable.From(false)},
			routes: []config.Policy{
				{
					From: "https://example.com",
					To:   upstream,
				},
			},
		},
		{
			name:   "global enabled route disabled",
			global: &config.OIDCBridge{},
			routes: []config.Policy{
				{
					From:       "https://example.com",
					To:         upstream,
					OidcBridge: nullable.From(config.OIDCBridge{Enabled: nullable.From(false)}),
				},
			},
		},
	}

	for _, tc := range globalEmpty {
		t.Run(tc.name, func(t *testing.T) {
			o := config.NewDefaultOptions()
			if tc.global != nil {
				o.OidcBridge = nullable.From(*tc.global)
			}
			o.Routes = tc.routes
			require.NoError(t, o.Validate())
			var c ClientLookup
			c.buildForConfig(o)
			assert.True(t, c.Empty())
		})
	}

	globalNonEmpty := []globalTestcase{
		{
			name:   "global enabled",
			global: &config.OIDCBridge{},
			routes: []config.Policy{
				{
					From: "https://example.com",
					To:   upstream,
				},
			},
		},
		{
			name:   "global disabled route enabled",
			global: &config.OIDCBridge{Enabled: nullable.From(false)},
			routes: []config.Policy{
				{
					From:       "https://example.com",
					To:         upstream,
					OidcBridge: nullable.From(config.OIDCBridge{}),
				},
			},
		},
	}

	for _, tc := range globalNonEmpty {
		t.Run(tc.name, func(t *testing.T) {
			o := config.NewDefaultOptions()
			if tc.global != nil {
				o.OidcBridge = nullable.From(*tc.global)
			}
			o.Routes = tc.routes
			require.NoError(t, o.Validate())
			var c ClientLookup
			c.buildForConfig(o)
			assert.False(t, c.Empty())
		})
	}
}
