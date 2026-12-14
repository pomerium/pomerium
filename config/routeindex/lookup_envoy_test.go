package routeindex_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	envoy_config_bootstrap_v3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_listener_v3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_config_route_v3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoy_extensions_filters_http_router_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	envoy_http_connection_manager "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/config/envoyconfig/filemgr"
	"github.com/pomerium/pomerium/config/routeindex"
	"github.com/pomerium/pomerium/pkg/envoy"
	"github.com/pomerium/pomerium/pkg/netutil"
)

type envoyMatch struct {
	url      string
	expected string
}

type envoyTestCase struct {
	name    string
	routes  []config.Policy
	matches []envoyMatch
}

// TestLookupMatchEnvoy is a conformance test to check that our Lookup table & policy.Matches
// functions matches how envoy actually routes the requests. A potential drift here could
// lead to bugs in components that rely on matching. This test will never be perfectly representative.
func TestLookupMatchEnvoy(t *testing.T) {
	tcs := []envoyTestCase{
		{
			name: "empty",
			matches: []envoyMatch{
				{
					url:      "https://example.com",
					expected: noRoute,
				},
			},
		},
		{
			name: "host",
			routes: []config.Policy{
				{
					Name: "a",
					From: "https://a.example.com",
				},
				{
					Name: "b",
					From: "https://b.example.com",
				},
				{
					Name: "non-default-port",
					From: "https://non-default-port.example.com:1234",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://a.example.com",
					expected: "a",
				},
				{
					url:      "https://b.example.com",
					expected: "b",
				},
				{
					url:      "https://c.example.com",
					expected: noRoute,
				},
				{
					url:      "https://non-default-port.example.com:1234",
					expected: "non-default-port",
				},
				{
					url:      "https://non-default-port.example.com",
					expected: noRoute,
				},
			},
		},
		{
			name: "path",
			routes: []config.Policy{
				{
					Name: "path",
					From: "https://example.com",
					Path: "/foo",
				},
				{
					Name:   "prefix",
					From:   "https://example.com",
					Prefix: "/bar",
				},
				{
					Name:  "regex",
					From:  "https://example.com",
					Regex: ".*/baz",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://example.com/foo",
					expected: "path",
				},
				{
					url:      "https://example.com/foo/something",
					expected: noRoute,
				},
				{
					url:      "https://example.com/bar/something",
					expected: "prefix",
				},
				{
					url:      "https://example.com/barbaz",
					expected: "prefix",
				},
				{
					url:      "https://example.com/foo/bar/baz",
					expected: "regex",
				},
			},
		},
		{
			name: "wildcard fallthrough",
			routes: []config.Policy{
				{
					Name:   "non-wildcard",
					From:   "https://non-wildcard.example.com",
					Prefix: "/path-prefix",
				},
				{
					Name: "wildcard",
					From: "https://*-wildcard.example.com",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://non-wildcard.example.com/path-prefix/foo-bar",
					expected: "non-wildcard",
				},
				{
					url:      "https://non-wildcard.example.com/non-matching-path",
					expected: noRoute,
				},
				{
					url:      "https://other-wildcard.example.com/some-path",
					expected: "wildcard",
				},
			},
		},
		{
			name: "trailing slash",
			routes: []config.Policy{
				{
					Name:   "prefix",
					From:   "https://prefix.example.com",
					Prefix: "/",
				},
				{
					Name: "path",
					From: "https://path.example.com",
					Path: "/",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://prefix.example.com",
					expected: "prefix",
				},
				{
					url:      "https://prefix.example.com/",
					expected: "prefix",
				},
				{
					url:      "https://path.example.com",
					expected: "path",
				},
				{
					url:      "https://path.example.com/",
					expected: "path",
				},
			},
		},
		{
			name: "prefix",
			routes: []config.Policy{
				{
					Name:   "app",
					From:   "https://prefix-app.example.com",
					Prefix: "/app",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://prefix-app.example.com/app",
					expected: "app",
				},
				{
					url:      "https://prefix-app.example.com/app/",
					expected: "app",
				},
				{
					url:      "https://prefix-app.example.com",
					expected: noRoute,
				},
			},
		},
		{
			name: "prefix order",
			routes: []config.Policy{
				{
					Name:   "admin",
					From:   "https://example.com",
					Prefix: "/admin",
				},
				{
					Name: "catch-all",
					From: "https://example.com",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://example.com/admin",
					expected: "admin",
				},
				{
					url:      "https://example.com/other",
					expected: "catch-all",
				},
			},
		},
		{
			name: "path order",
			routes: []config.Policy{
				{
					Name: "admin",
					From: "https://example.com",
					Path: "/admin",
				},
				{
					Name: "catch-all",
					From: "https://example.com",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://example.com/admin",
					expected: "admin",
				},
			},
		},
		{
			name: "regex order",
			routes: []config.Policy{
				{
					Name:  "admin",
					From:  "https://example.com",
					Regex: "^/admin.*",
				},
				{
					Name: "catch-all",
					From: "https://example.com",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://example.com/admin",
					expected: "admin",
				},
			},
		},
		{
			name: "catch-all order",
			routes: []config.Policy{
				{
					Name: "catch-all",
					From: "https://example.com",
				},
				{
					Name:   "admin",
					From:   "https://example.com",
					Prefix: "/admin",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://example.com/admin",
					expected: "catch-all",
				},
			},
		},
		{
			name: "host shadows wildcard",
			routes: []config.Policy{
				{
					Name: "wildcard",
					From: "https://*.example.com",
				},
				{
					Name:   "api-admin",
					From:   "https://api.example.com",
					Prefix: "/admin",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://api.example.com/admin",
					expected: "api-admin",
				},
				{
					url:      "https://api.example.com/other",
					expected: noRoute,
				},
				{
					url:      "https://other.example.com/other",
					expected: "wildcard",
				},
			},
		},
		{
			name: "wildcard prefix order",
			routes: []config.Policy{
				{
					Name:   "admin",
					From:   "https://*.example.com",
					Prefix: "/admin",
				},
				{
					Name: "catch-all",
					From: "https://*.example.com",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://a.example.com/admin",
					expected: "admin",
				},
				{
					url:      "https://a.example.com/other",
					expected: "catch-all",
				},
			},
		},
		{
			name: "nested wildcard",
			routes: []config.Policy{
				{
					Name: "example",
					From: "https://*.example.com",
				},
				{
					Name: "foo",
					From: "https://*.foo.example.com",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://a.foo.example.com",
					expected: "example",
				},
			},
		},
		{
			name: "nested wildcard order",
			routes: []config.Policy{
				{
					Name: "foo",
					From: "https://*.foo.example.com",
				},
				{
					Name: "example",
					From: "https://*.example.com",
				},
			},
			matches: []envoyMatch{
				{
					url:      "https://a.foo.example.com",
					expected: "foo",
				},
				{
					url:      "https://a.example.com",
					expected: "example",
				},
			},
		},
	}

	envoyPath, err := envoy.Extract()
	require.NoError(t, err)

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assertEnvoyConformance(t, envoyPath, tc)
		})
	}
}

func assertEnvoyConformance(t *testing.T, envoyPath string, tc envoyTestCase) {
	t.Helper()
	for i := range tc.routes {
		tc.routes[i].ID = uuid.NewString()
		tc.routes[i].To = config.WeightedURLs{{URL: url.URL{Scheme: "http", Host: "localhost:1234"}}}
	}
	o := config.NewDefaultOptions()
	o.Routes = tc.routes
	require.NoError(t, o.Validate())

	addr := startStandaloneEnvoy(t, envoyPath, policyIDRouteConfiguration(t, config.New(o)))
	l := routeindex.New(o)

	for _, m := range tc.matches {
		u, err := url.Parse(m.url)
		require.NoError(t, err)

		envoyID, envoyMatched := envoyPolicyID(t, addr, u)
		envoyRoute := noRoute
		if envoyMatched {
			envoyRoute = requireRouteName(t, o.Routes, envoyID)
		}
		indexRoute := noRoute
		if r := l.Match(u, routeindex.MatchOptions{}); r != nil {
			indexRoute = r.Name
		}

		assert.Equal(t, envoyRoute, indexRoute,
			"%s: envoy routed to %s, index matched %s", m.url, envoyRoute, indexRoute)
		assert.Equal(t, m.expected, envoyRoute,
			"%s: expected envoy to route to %s, envoy routed to %s", m.url, m.expected, envoyRoute)
	}
}

func requireRouteName(t *testing.T, routes []config.Policy, id string) string {
	t.Helper()
	for i := range routes {
		if routes[i].ID == id {
			return routes[i].Name
		}
	}
	require.FailNow(t, "envoy routed to unknown policy ID "+id)
	return ""
}

// envoyPolicyID returns the ID of the policy envoy routes u to; false on a 404.
func envoyPolicyID(t *testing.T, addr string, u *url.URL) (string, bool) {
	t.Helper()
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+path, nil)
	require.NoError(t, err)
	req.Host = u.Host

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)

	if res.StatusCode == http.StatusNotFound {
		return "", false
	}
	require.Equal(t, http.StatusOK, res.StatusCode)
	id, ok := strings.CutPrefix(string(body), policyIDPrefix)
	require.True(t, ok, "envoy matched non-policy route %q", body)
	return id, true
}

const (
	policyIDPrefix = "id="
	noRoute        = "NO_MATCH"
)

// startStandaloneEnvoy serves the route configuration on a static listener and returns the listener address.
func startStandaloneEnvoy(t *testing.T, envoyPath string, rc *envoy_config_route_v3.RouteConfiguration) string {
	t.Helper()

	ports, err := netutil.AllocatePorts(2)
	require.NoError(t, err)
	listenPort, err := strconv.ParseUint(ports[0], 10, 32)
	require.NoError(t, err)
	adminPort, err := strconv.ParseUint(ports[1], 10, 32)
	require.NoError(t, err)

	hcm := &envoy_http_connection_manager.HttpConnectionManager{
		StatPrefix:     "ingress",
		RouteSpecifier: &envoy_http_connection_manager.HttpConnectionManager_RouteConfig{RouteConfig: rc},
		HttpFilters: []*envoy_http_connection_manager.HttpFilter{{
			Name:       "envoy.filters.http.router",
			ConfigType: &envoy_http_connection_manager.HttpFilter_TypedConfig{TypedConfig: mustAny(t, &envoy_extensions_filters_http_router_v3.Router{})},
		}},
		MergeSlashes:                 true,
		NormalizePath:                wrapperspb.Bool(true),
		PathWithEscapedSlashesAction: envoy_http_connection_manager.HttpConnectionManager_REJECT_REQUEST,
	}
	bs := &envoy_config_bootstrap_v3.Bootstrap{
		Admin: &envoy_config_bootstrap_v3.Admin{Address: localAddress(uint32(adminPort))},
		StaticResources: &envoy_config_bootstrap_v3.Bootstrap_StaticResources{
			Listeners: []*envoy_config_listener_v3.Listener{{
				Name:    "main",
				Address: localAddress(uint32(listenPort)),
				FilterChains: []*envoy_config_listener_v3.FilterChain{{
					Filters: []*envoy_config_listener_v3.Filter{{
						Name:       "envoy.filters.network.http_connection_manager",
						ConfigType: &envoy_config_listener_v3.Filter_TypedConfig{TypedConfig: mustAny(t, hcm)},
					}},
				}},
			}},
		},
	}

	data, err := protojson.Marshal(bs)
	require.NoError(t, err)
	cfgPath := filepath.Join(t.TempDir(), "envoy.json")
	require.NoError(t, os.WriteFile(cfgPath, data, 0o600))

	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, envoyPath, "-c", cfgPath, "--log-level", "warn", "--use-dynamic-base-id")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})

	readyURL := fmt.Sprintf("http://127.0.0.1:%d/ready", adminPort)
	require.Eventually(t, func() bool {
		res, err := http.Get(readyURL) //nolint:noctx
		if err != nil {
			return false
		}
		res.Body.Close()
		return res.StatusCode == http.StatusOK
	}, 30*time.Second, 10*time.Millisecond, "envoy not ready")

	return net.JoinHostPort("127.0.0.1", ports[0])
}

// policyIDRouteConfiguration returns the builder's main RouteConfiguration
// with each route action replaced by a direct_response: policyIDPrefix plus
// the policy ID for policy routes, the route name otherwise.
func policyIDRouteConfiguration(t *testing.T, cfg *config.Config) *envoy_config_route_v3.RouteConfiguration {
	t.Helper()

	b := envoyconfig.New("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0", filemgr.NewManager(), nil, true)
	rcs, err := b.BuildRouteConfigurations(t.Context(), cfg)
	require.NoError(t, err)
	var rc *envoy_config_route_v3.RouteConfiguration
	for _, c := range rcs {
		if c.Name == "main" {
			rc = c.Config.(*envoy_config_route_v3.RouteConfiguration)
		}
	}
	require.NotNil(t, rc)

	ids := map[string]string{}
	for i, p := range cfg.Options.GetAllPoliciesIndexed() {
		ids[fmt.Sprintf("policy-%d", i)] = p.ID
	}

	for i, vh := range rc.VirtualHosts {
		stripped := &envoy_config_route_v3.VirtualHost{Name: vh.Name, Domains: vh.Domains}
		for _, r := range vh.Routes {
			body := r.Name
			if id, ok := ids[r.Name]; ok {
				body = policyIDPrefix + id
			}
			stripped.Routes = append(stripped.Routes, &envoy_config_route_v3.Route{
				Name:  r.Name,
				Match: r.Match,
				Action: &envoy_config_route_v3.Route_DirectResponse{
					DirectResponse: &envoy_config_route_v3.DirectResponseAction{
						Status: http.StatusOK,
						Body: &envoy_config_core_v3.DataSource{
							Specifier: &envoy_config_core_v3.DataSource_InlineString{InlineString: body},
						},
					},
				},
			})
		}
		rc.VirtualHosts[i] = stripped
	}
	return rc
}

func localAddress(port uint32) *envoy_config_core_v3.Address {
	return &envoy_config_core_v3.Address{
		Address: &envoy_config_core_v3.Address_SocketAddress{
			SocketAddress: &envoy_config_core_v3.SocketAddress{
				Address:       "127.0.0.1",
				PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{PortValue: port},
			},
		},
	}
}

func mustAny(t *testing.T, m proto.Message) *anypb.Any {
	t.Helper()
	a, err := anypb.New(m)
	require.NoError(t, err)
	return a
}
