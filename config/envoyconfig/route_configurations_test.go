package envoyconfig

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig/filemgr"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func TestBuilder_buildMainRouteConfiguration(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cfg := config.New(&config.Options{
		CookieName:             "pomerium",
		DefaultUpstreamTimeout: time.Second * 3,
		SharedKey:              cryptutil.NewBase64Key(),
		Services:               "proxy",
		Policies: []config.Policy{
			{
				From: "https://*.example.com",
				To:   mustParseWeightedURLs(t, "https://www.example.com"),
			},
			{
				From: "ssh://should-be-ignored",
				To:   mustParseWeightedURLs(t, "ssh://ignored:22"),
			},
		},
	})
	b := New("connect", "grpc", "http", "debug", "metrics", filemgr.NewManager(), true)
	routeConfiguration, err := b.buildMainRouteConfiguration(ctx, cfg)
	assert.NoError(t, err)
	testutil.AssertProtoJSONEqual(t, `{
		"name": "main",
		"validateClusters": false,
		"virtualHosts": [
			{
				"name": "catch-all",
				"domains": ["*"],
				"routes": [
					`+protojson.Format(b.buildControlPlanePathRoute(cfg.Options, "/ping"))+`,
					`+protojson.Format(b.buildControlPlanePathRoute(cfg.Options, "/healthz"))+`,
					`+protojson.Format(b.buildControlPlanePathRoute(cfg.Options, "/.pomerium"))+`,
					`+protojson.Format(b.buildControlPlanePrefixRoute(cfg.Options, "/.pomerium/"))+`,
					`+protojson.Format(b.buildControlPlanePathRoute(cfg.Options, "/.well-known/pomerium"))+`,
					`+protojson.Format(b.buildControlPlanePrefixRoute(cfg.Options, "/.well-known/pomerium/"))+`,
					{
						"name": "policy-0",
						"decorator": {
							"operation": "ingress: ${method} ${host}${path}",
							"propagate": false
						},
						"match": {
							"headers": [
								{ "name": ":authority", "stringMatch": { "safeRegex": { "regex": "^(.*)\\.example\\.com$" } }}
							],
							"prefix": "/"
						},
						"metadata": {
							"filterMetadata": {
								"envoy.filters.http.lua": {
									"remove_impersonate_headers": false,
									"remove_pomerium_cookie": "pomerium",
									"rewrite_response_headers": []
								}
							}
						},
						"requestHeadersToRemove": [
							"x-pomerium-jwt-assertion",
							"x-pomerium-jwt-assertion-for"
						],
						"responseHeadersToRemove": ["NEL", "Report-To", "Reporting-Endpoints"],
						"responseHeadersToAdd": [
							{ "appendAction": "OVERWRITE_IF_EXISTS_OR_ADD", "header": { "key": "X-Frame-Options", "value": "SAMEORIGIN" } },
							{ "appendAction": "OVERWRITE_IF_EXISTS_OR_ADD", "header": { "key": "X-XSS-Protection", "value": "1; mode=block" } }
						],
						"route": {
							"appendXForwardedHost": true,
							"autoHostRewrite": true,
							"cluster": "route-5fbd81d8f19363f4",
							"hashPolicy": [
								{ "header": { "headerName": "x-pomerium-routing-key" }, "terminal": true },
								{
									"cookie": {
										"name": "pomerium_affinity",
										"path": "/",
										"ttl":  "31536000s",
										"attributes": [{"name":"Secure"}]
									},
									"terminal": true
								}
							],
							"timeout": "3s",
							"upgradeConfigs": [
								{ "enabled": false, "upgradeType": "websocket" },
								{ "enabled": false, "upgradeType": "spdy/3.1" }
							]
						},
						"typedPerFilterConfig": {
							"envoy.filters.http.ext_authz": {
								"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
								"checkSettings": {
									"contextExtensions": {
										"internal": "false",
										"route_checksum": "17845885019759847080",
										"route_id": "5fbd81d8f19363f4"
									}
								}
							}
						}
					},
					{
						"name": "policy-0",
						"decorator": {
							"operation": "ingress: ${method} ${host}${path}",
							"propagate": false
						},
						"match": {
							"headers": [
								{ "name": ":authority", "stringMatch": { "safeRegex": { "regex": "^(.*)\\.example\\.com:443$" } }}
							],
							"prefix": "/"
						},
						"metadata": {
							"filterMetadata": {
								"envoy.filters.http.lua": {
									"remove_impersonate_headers": false,
									"remove_pomerium_cookie": "pomerium",
									"rewrite_response_headers": []
								}
							}
						},
						"requestHeadersToRemove": [
							"x-pomerium-jwt-assertion",
							"x-pomerium-jwt-assertion-for"
						],
						"responseHeadersToRemove": ["NEL", "Report-To", "Reporting-Endpoints"],
						"responseHeadersToAdd": [
							{ "appendAction": "OVERWRITE_IF_EXISTS_OR_ADD", "header": { "key": "X-Frame-Options", "value": "SAMEORIGIN" } },
							{ "appendAction": "OVERWRITE_IF_EXISTS_OR_ADD", "header": { "key": "X-XSS-Protection", "value": "1; mode=block" } }
						],
						"route": {
							"appendXForwardedHost": true,
							"autoHostRewrite": true,
							"cluster": "route-5fbd81d8f19363f4",
							"hashPolicy": [
								{ "header": { "headerName": "x-pomerium-routing-key" }, "terminal": true },
								{
									"cookie": {
										"name": "pomerium_affinity",
										"path": "/",
										"ttl":  "31536000s",
										"attributes": [{"name":"Secure"}]
									},
									"terminal": true
								}
							],
							"timeout": "3s",
							"upgradeConfigs": [
								{ "enabled": false, "upgradeType": "websocket" },
								{ "enabled": false, "upgradeType": "spdy/3.1" }
							]
						},
						"typedPerFilterConfig": {
							"envoy.filters.http.ext_authz": {
								"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
								"checkSettings": {
									"contextExtensions": {
										"internal": "false",
										"route_checksum": "17845885019759847080",
										"route_id": "5fbd81d8f19363f4"
									}
								}
							}
						}
					}
				]
			}
		]

	}`, routeConfiguration)
}

func TestBuilder_buildMainRouteConfigurationHasNoGRPCRoutes(t *testing.T) {
	t.Parallel()

	options := config.NewDefaultOptions()
	options.SharedKey = cryptutil.NewBase64Key()
	options.Addr = ":8443"
	options.GRPCAddr = ":8443"
	cfg := config.New(options)
	b := New("connect", "grpc", "http", "debug", "metrics", filemgr.NewManager(), true)
	routeConfiguration, err := b.buildMainRouteConfiguration(t.Context(), cfg)
	require.NoError(t, err)
	for _, vh := range routeConfiguration.GetVirtualHosts() {
		for _, r := range vh.GetRoutes() {
			assert.NotEqual(t, "pomerium-control-plane-grpc", r.GetRoute().GetCluster(), "virtual host %s, route %s", vh.GetName(), r.GetName())
		}
	}
}

func TestBuilder_buildSSHRouteConfiguration(t *testing.T) {
	t.Parallel()

	cfg := config.New(&config.Options{
		CookieName:             "pomerium",
		DefaultUpstreamTimeout: time.Second * 3,
		SharedKey:              cryptutil.NewBase64Key(),
		Services:               "proxy",
		Policies: []config.Policy{
			{
				From: "https://should-be-ignored.example.com",
				To:   mustParseWeightedURLs(t, "https://ignored"),
			},
			{
				From: "ssh://host1",
				To:   mustParseWeightedURLs(t, "ssh://target1:22"),
			},
			{
				From: "ssh://host2",
				To:   mustParseWeightedURLs(t, "ssh://target2:22"),
			},
		},
	})
	routeConfiguration, err := buildSSHRouteConfiguration(cfg)
	assert.NoError(t, err)
	testutil.AssertProtoJSONEqual(t, `{
		"name": "ssh",
		"routes": {
			"matcherList": {
				"matchers": [
					{
						"predicate": {
							"singlePredicate": {
								"input": {
									"name": "host",
									"typedConfig": {
										"@type": "type.googleapis.com/envoy.extensions.filters.network.generic_proxy.matcher.v3.HostMatchInput"
									}
								},
								"valueMatch": {
									"exact": "host1"
								}
							}
						},
						"onMatch": {
							"action": {
								"name": "route",
								"typedConfig": {
									"@type": "type.googleapis.com/envoy.extensions.filters.network.generic_proxy.action.v3.RouteAction",
									"cluster": "`+GetClusterID(&cfg.Options.Policies[1])+`",
									"timeout": "0s"
								}
							}
						}
					},
					{
						"predicate": {
							"singlePredicate": {
								"input": {
									"name": "host",
									"typedConfig": {
										"@type": "type.googleapis.com/envoy.extensions.filters.network.generic_proxy.matcher.v3.HostMatchInput"
									}
								},
								"valueMatch": {
									"exact": "host2"
								}
							}
						},
						"onMatch": {
							"action": {
								"name": "route",
								"typedConfig": {
									"@type": "type.googleapis.com/envoy.extensions.filters.network.generic_proxy.action.v3.RouteAction",
									"cluster": "`+GetClusterID(&cfg.Options.Policies[2])+`",
									"timeout": "0s"
								}
							}
						}
					}
				]
			}
		}
	}`, routeConfiguration)
}

func TestBuilder_buildSSHRouteConfigurationErrors(t *testing.T) {
	t.Parallel()

	t.Run("invalid From url", func(t *testing.T) {
		cfg := config.New(config.NewDefaultOptions())
		cfg.Options.SSHAddr = "0.0.0.0:22"
		cfg.Options.Policies = []config.Policy{
			{From: "ssh://\x7f", To: mustParseWeightedURLs(t, "ssh://to1:22")},
		}
		_, err := buildSSHRouteConfiguration(cfg)
		assert.Error(t, err)
	})
	t.Run("multiple To urls", func(t *testing.T) {
		cfg := config.New(config.NewDefaultOptions())
		cfg.Options.SSHAddr = "0.0.0.0:22"
		cfg.Options.Policies = []config.Policy{
			{From: "ssh://host1", To: mustParseWeightedURLs(t, "ssh://to1:22", "ssh://to2:22")},
		}
		_, err := buildSSHRouteConfiguration(cfg)
		assert.Error(t, err)
	})
	t.Run("To url missing scheme", func(t *testing.T) {
		cfg := config.New(config.NewDefaultOptions())
		cfg.Options.SSHAddr = "0.0.0.0:22"
		cfg.Options.Policies = []config.Policy{
			{From: "ssh://host1", To: mustParseWeightedURLs(t, "http://to1:22")},
		}
		_, err := buildSSHRouteConfiguration(cfg)
		assert.Error(t, err)
	})
}

func Test_getAllDomains(t *testing.T) {
	t.Parallel()

	cert, err := cryptutil.GenerateCertificate(nil, "*.unknown.example.com")
	require.NoError(t, err)
	certPEM, keyPEM, err := cryptutil.EncodeCertificate(cert)
	require.NoError(t, err)

	options := &config.Options{
		Addr:                          "127.0.0.1:9000",
		Services:                      "all",
		AuthenticateURLString:         "https://authenticate.example.com",
		AuthenticateInternalURLString: "https://authenticate.int.example.com",
		Policies: []config.Policy{
			{From: "http://a.example.com"},
			{From: "https://b.example.com"},
			{From: "https://c.example.com"},
			{From: "https://d.unknown.example.com"},
		},
		Cert: base64.StdEncoding.EncodeToString(certPEM),
		Key:  base64.StdEncoding.EncodeToString(keyPEM),
	}
	t.Run("routable", func(t *testing.T) {
		actual, _, err := getAllRouteableHosts(options)
		require.NoError(t, err)
		expect := []string{
			"a.example.com",
			"a.example.com:80",
			"authenticate.example.com",
			"authenticate.example.com:443",
			"authenticate.int.example.com",
			"authenticate.int.example.com:443",
			"b.example.com",
			"b.example.com:443",
			"c.example.com",
			"c.example.com:443",
			"d.unknown.example.com",
			"d.unknown.example.com:443",
		}
		assert.Equal(t, expect, actual)
	})

	t.Run("exclude default authenticate", func(t *testing.T) {
		options := config.NewDefaultOptions()
		options.Policies = []config.Policy{
			{From: "https://a.example.com"},
		}
		actual, _, err := getAllRouteableHosts(options)
		require.NoError(t, err)
		assert.Equal(t, []string{"a.example.com"}, actual)
	})
}

func Test_urlMatchesHost(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		sourceURL string
		host      string
		matches   bool
	}{
		{"no port", "http://example.com", "example.com", true},
		{"host http port", "http://example.com", "example.com:80", true},
		{"host https port", "https://example.com", "example.com:443", true},
		{"with port", "https://example.com:443", "example.com:443", true},
		{"url port", "https://example.com:443", "example.com", true},
		{"non standard port", "http://example.com:81", "example.com", false},
		{"non standard host port", "http://example.com:81", "example.com:80", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.matches, urlMatchesHost(mustParseURL(t, tc.sourceURL), tc.host),
				"urlMatchesHost(%s,%s)", tc.sourceURL, tc.host)
		})
	}
}
