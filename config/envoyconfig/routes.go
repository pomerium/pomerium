package envoyconfig

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_route_v3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoy_type_matcher_v3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/mcp"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
)

const (
	httpCluster = "pomerium-control-plane-http"
)

func (b *Builder) buildGRPCRoutes() ([]*envoy_config_route_v3.Route, error) {
	action := &envoy_config_route_v3.Route_Route{
		Route: &envoy_config_route_v3.RouteAction{
			ClusterSpecifier: &envoy_config_route_v3.RouteAction_Cluster{
				Cluster: "pomerium-control-plane-grpc",
			},
		},
	}
	return []*envoy_config_route_v3.Route{{
		Name: "pomerium-grpc",
		Match: &envoy_config_route_v3.RouteMatch{
			PathSpecifier: &envoy_config_route_v3.RouteMatch_Prefix{
				Prefix: "/",
			},
			Grpc: &envoy_config_route_v3.RouteMatch_GrpcRouteMatchOptions{},
		},
		Action: action,
		TypedPerFilterConfig: map[string]*anypb.Any{
			PerFilterConfigExtAuthzName: PerFilterConfigExtAuthzDisabled(),
		},
	}}, nil
}

func (b *Builder) buildPomeriumHTTPRoutes(
	options *config.Options,
	host string,
	isMCPHost bool,
) ([]*envoy_config_route_v3.Route, error) {
	var routes []*envoy_config_route_v3.Route

	// if this is the pomerium proxy in front of the authenticate service, don't add
	// these routes since they will be handled by authenticate
	isFrontingAuthenticate, err := isProxyFrontingAuthenticate(options, host)
	if err != nil {
		return nil, err
	}
	if !isFrontingAuthenticate {
		// Add common routes
		routes = append(
			routes,
			b.buildControlPlanePathRoute(options, endpoints.PathPing),
			b.buildControlPlanePathRoute(options, endpoints.PathHealthz),
			b.buildControlPlanePathRoute(options, endpoints.PathPomeriumDashboard),
			b.buildControlPlanePrefixRoute(options, endpoints.PathPomeriumDashboard+"/"),
			b.buildControlPlanePathRoute(options, endpoints.PathWellKnownPomerium),
			b.buildControlPlanePrefixRoute(options, endpoints.PathWellKnownPomerium+"/"),
		)

		if options.IsRuntimeFlagSet(config.RuntimeFlagMCP) && isMCPHost {
			routes = append(
				routes,
				b.buildControlPlanePathRoute(options, mcp.WellKnownAuthorizationServerEndpoint),
				b.buildControlPlanePrefixRoute(options, mcp.WellKnownProtectedResourceEndpoint),
			)
		}
	}

	authRoutes, err := b.buildPomeriumAuthenticateHTTPRoutes(options, host)
	if err != nil {
		return nil, err
	}
	routes = append(routes, authRoutes...)
	return routes, nil
}

func (b *Builder) buildPomeriumAuthenticateHTTPRoutes(
	options *config.Options,
	host string,
) ([]*envoy_config_route_v3.Route, error) {
	if !config.IsAuthenticate(options.Services) {
		return nil, nil
	}

	for _, fn := range []func() (*url.URL, error){
		options.GetAuthenticateURL,
		options.GetInternalAuthenticateURL,
	} {
		u, err := fn()
		if err != nil {
			return nil, err
		}
		if urlMatchesHost(u, host) {
			return []*envoy_config_route_v3.Route{
				b.buildControlPlanePathRoute(options, endpoints.PathAuthenticateCallback),
				b.buildControlPlanePathRoute(options, "/"),
				b.buildControlPlanePathRoute(options, endpoints.PathRobotsTxt),
				b.buildControlPlanePrefixRoute(options, "/oidc/"),
				b.buildControlPlanePathRoute(options, endpoints.PathWellKnownOpenIDConfiguration),
			}, nil
		}
	}
	return nil, nil
}

func (b *Builder) buildControlPlanePathRoute(
	options *config.Options,
	path string,
) *envoy_config_route_v3.Route {
	r := &envoy_config_route_v3.Route{
		Name: "pomerium-path-" + path,
		Match: &envoy_config_route_v3.RouteMatch{
			PathSpecifier: &envoy_config_route_v3.RouteMatch_Path{Path: path},
		},
		Decorator: &envoy_config_route_v3.Decorator{
			Operation: "internal: ${method} ${host}${path}",
		},
		Action: &envoy_config_route_v3.Route_Route{
			Route: &envoy_config_route_v3.RouteAction{
				ClusterSpecifier: &envoy_config_route_v3.RouteAction_Cluster{
					Cluster: httpCluster,
				},
			},
		},
		ResponseHeadersToAdd: toEnvoyHeaders(options.GetSetResponseHeaders()),
		TypedPerFilterConfig: map[string]*anypb.Any{
			PerFilterConfigExtAuthzName: PerFilterConfigExtAuthzContextExtensions(MakeExtAuthzContextExtensions(true, "", 0)),
		},
	}
	return r
}

func (b *Builder) buildControlPlanePrefixRoute(
	options *config.Options,
	prefix string,
) *envoy_config_route_v3.Route {
	r := &envoy_config_route_v3.Route{
		Name: "pomerium-prefix-" + prefix,
		Match: &envoy_config_route_v3.RouteMatch{
			PathSpecifier: &envoy_config_route_v3.RouteMatch_Prefix{Prefix: prefix},
		},
		Decorator: &envoy_config_route_v3.Decorator{
			Operation: "internal: ${method} ${host}${path}",
		},
		Action: &envoy_config_route_v3.Route_Route{
			Route: &envoy_config_route_v3.RouteAction{
				ClusterSpecifier: &envoy_config_route_v3.RouteAction_Cluster{
					Cluster: httpCluster,
				},
			},
		},
		ResponseHeadersToAdd: toEnvoyHeaders(options.GetSetResponseHeaders()),
		TypedPerFilterConfig: map[string]*anypb.Any{
			PerFilterConfigExtAuthzName: PerFilterConfigExtAuthzContextExtensions(MakeExtAuthzContextExtensions(true, "", 0)),
		},
	}
	return r
}

// GetClusterID returns a cluster ID
var GetClusterID = func(policy *config.Policy) string {
	prefix := getClusterStatsName(policy)
	if prefix == "" {
		prefix = "route"
	}

	id, _ := policy.RouteID()
	return fmt.Sprintf("%s-%s", prefix, id)
}

// getClusterStatsName returns human readable name that would be used by envoy to emit statistics, available as envoy_cluster_name label
func getClusterStatsName(policy *config.Policy) string {
	if policy.StatName.IsValid() {
		return policy.StatName.String
	}
	return policy.Name
}

func (b *Builder) buildRoutesForPoliciesWithHost(
	cfg *config.Config,
	host string,
) ([]*envoy_config_route_v3.Route, error) {
	var routes []*envoy_config_route_v3.Route
	for i, p := range cfg.Options.GetAllPoliciesIndexed() {
		policy := p
		fromURL, err := urlutil.ParseAndValidateURL(policy.From)
		if err != nil {
			return nil, err
		}

		if !urlMatchesHost(fromURL, host) {
			continue
		}

		policyRoutes, err := b.buildRoutesForPolicy(cfg, policy, fmt.Sprintf("policy-%d", i))
		if err != nil {
			return nil, err
		}

		routes = append(routes, policyRoutes...)
	}
	return routes, nil
}

func (b *Builder) buildRoutesForPoliciesWithCatchAll(
	cfg *config.Config,
) ([]*envoy_config_route_v3.Route, error) {
	var routes []*envoy_config_route_v3.Route
	for i, policy := range cfg.Options.GetAllPoliciesIndexed() {
		fromURL, err := urlutil.ParseAndValidateURL(policy.From)
		if err != nil {
			return nil, err
		}

		if !strings.Contains(fromURL.Host, "*") {
			continue
		}

		policyRoutes, err := b.buildRoutesForPolicy(cfg, policy, fmt.Sprintf("policy-%d", i))
		if err != nil {
			return nil, err
		}

		routes = append(routes, policyRoutes...)
	}
	return routes, nil
}

func (b *Builder) buildRoutesForPolicy(
	cfg *config.Config,
	policy *config.Policy,
	name string,
) ([]*envoy_config_route_v3.Route, error) {
	fromURL, err := urlutil.ParseAndValidateURL(policy.From)
	if err != nil {
		return nil, err
	}

	var routes []*envoy_config_route_v3.Route
	if strings.Contains(fromURL.Host, "*") {
		// we have to match '*.example.com' and '*.example.com:443', so there are two routes
		for _, host := range urlutil.GetDomainsForURL(fromURL, !cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagMatchAnyIncomingPort)) {
			route, err := b.buildRouteForPolicyAndMatch(cfg, policy, name, mkRouteMatchForHost(cfg.Options, policy, host))
			if err != nil {
				return nil, err
			}
			routes = append(routes, route)
		}
	} else {
		route, err := b.buildRouteForPolicyAndMatch(cfg, policy, name, mkRouteMatch(policy))
		if err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	return routes, nil
}

func (b *Builder) buildRouteForPolicyAndMatch(
	cfg *config.Config,
	policy *config.Policy,
	name string,
	match *envoy_config_route_v3.RouteMatch,
) (*envoy_config_route_v3.Route, error) {
	fromURL, err := urlutil.ParseAndValidateURL(policy.From)
	if err != nil {
		return nil, err
	}

	routeID, err := policy.RouteID()
	if err != nil {
		return nil, err
	}

	routeHostname := fromURL.Hostname()
	routeChecksum := policy.Checksum()

	route := &envoy_config_route_v3.Route{
		Name:  name,
		Match: match,
		Decorator: &envoy_config_route_v3.Decorator{
			Operation: "ingress: ${method} ${host}${path}",
			Propagate: wrapperspb.Bool(false),
		},
		Metadata:               &envoy_config_core_v3.Metadata{},
		RequestHeadersToRemove: getRequestHeadersToRemove(cfg.Options, policy),
		ResponseHeadersToAdd:   toEnvoyHeaders(cfg.Options.GetSetResponseHeadersForPolicy(policy)),
	}
	if policy.Redirect != nil {
		action, err := b.buildPolicyRouteRedirectAction(policy.Redirect)
		if err != nil {
			return nil, err
		}
		route.Action = &envoy_config_route_v3.Route_Redirect{Redirect: action}
	} else if policy.Response != nil {
		action := b.buildPolicyRouteDirectResponseAction(policy.Response)
		route.Action = &envoy_config_route_v3.Route_DirectResponse{DirectResponse: action}
	} else {
		action, err := b.buildPolicyRouteRouteAction(cfg.Options, policy)
		if err != nil {
			return nil, err
		}
		route.Action = &envoy_config_route_v3.Route_Route{Route: action}
	}

	luaMetadata := map[string]*structpb.Value{
		"rewrite_response_headers": getRewriteHeadersMetadata(policy.RewriteResponseHeaders),
	}

	// disable authentication entirely when the proxy is fronting authenticate
	isFrontingAuthenticate, err := isProxyFrontingAuthenticate(cfg.Options, routeHostname)
	if err != nil {
		return nil, err
	}
	isConsoleRoute := policy.IsConsoleRoute(cfg.Options)
	if isFrontingAuthenticate {
		route.TypedPerFilterConfig = map[string]*anypb.Any{
			PerFilterConfigExtAuthzName: PerFilterConfigExtAuthzDisabled(),
		}
	} else {
		extAuthzOpts := MakeExtAuthzContextExtensions(false, routeID, routeChecksum)
		if isConsoleRoute {
			extAuthzOpts["console"] = "true"
		}
		extAuthzCfg := PerFilterConfigExtAuthzContextExtensions(extAuthzOpts)
		if policy.IsMCPServer() {
			extAuthzCfg = PerFilterConfigExtAuthzContextExtensionsWithBody(policy.MCP.Server.GetMaxRequestBytes(), extAuthzOpts)
		}
		route.TypedPerFilterConfig = map[string]*anypb.Any{
			PerFilterConfigExtAuthzName: extAuthzCfg,
		}
		luaMetadata["remove_pomerium_cookie"] = &structpb.Value{
			Kind: &structpb.Value_StringValue{
				StringValue: cfg.Options.CookieName,
			},
		}
		luaMetadata["remove_impersonate_headers"] = &structpb.Value{
			Kind: &structpb.Value_BoolValue{
				BoolValue: policy.IsForKubernetes(),
			},
		}
	}

	if policy.IsForKubernetes() {
		for _, hdr := range b.reproxy.GetPolicyIDHeaders(routeID) {
			route.RequestHeadersToAdd = append(route.RequestHeadersToAdd,
				&envoy_config_core_v3.HeaderValueOption{
					Header: &envoy_config_core_v3.HeaderValue{
						Key:   hdr[0],
						Value: hdr[1],
					},
					AppendAction: envoy_config_core_v3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
				})
		}
	}

	route.Metadata.FilterMetadata = map[string]*structpb.Struct{
		"envoy.filters.http.lua": {Fields: luaMetadata},
	}

	if isConsoleRoute {
		route.RequestHeadersToAdd = append(
			route.RequestHeadersToAdd,
			&envoy_config_core_v3.HeaderValueOption{
				Header: &envoy_config_core_v3.HeaderValue{
					Key:   "x-pomerium-upstream-cluster",
					Value: "%UPSTREAM_CLUSTER_RAW%",
				},
				AppendAction: envoy_config_core_v3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			},
		)
	}

	return route, nil
}

func (b *Builder) buildPolicyRouteDirectResponseAction(r *config.DirectResponse) *envoy_config_route_v3.DirectResponseAction {
	return &envoy_config_route_v3.DirectResponseAction{
		Status: uint32(r.Status),
		Body: &envoy_config_core_v3.DataSource{
			Specifier: &envoy_config_core_v3.DataSource_InlineString{
				InlineString: r.Body,
			},
		},
	}
}

func (b *Builder) buildPolicyRouteRedirectAction(r *config.PolicyRedirect) (*envoy_config_route_v3.RedirectAction, error) {
	action := &envoy_config_route_v3.RedirectAction{}
	switch {
	case r.HTTPSRedirect != nil:
		action.SchemeRewriteSpecifier = &envoy_config_route_v3.RedirectAction_HttpsRedirect{
			HttpsRedirect: *r.HTTPSRedirect,
		}
	case r.SchemeRedirect != nil:
		action.SchemeRewriteSpecifier = &envoy_config_route_v3.RedirectAction_SchemeRedirect{
			SchemeRedirect: *r.SchemeRedirect,
		}
	}
	if r.HostRedirect != nil {
		action.HostRedirect = *r.HostRedirect
	}
	if r.PortRedirect != nil {
		action.PortRedirect = *r.PortRedirect
	}
	switch {
	case r.PathRedirect != nil:
		action.PathRewriteSpecifier = &envoy_config_route_v3.RedirectAction_PathRedirect{
			PathRedirect: *r.PathRedirect,
		}
	case r.PrefixRewrite != nil:
		action.PathRewriteSpecifier = &envoy_config_route_v3.RedirectAction_PrefixRewrite{
			PrefixRewrite: *r.PrefixRewrite,
		}
	}
	if r.ResponseCode != nil {
		action.ResponseCode, _ = r.GetEnvoyResponseCode()
	}
	if r.StripQuery != nil {
		action.StripQuery = *r.StripQuery
	}
	return action, nil
}

func (b *Builder) buildPolicyRouteRouteAction(options *config.Options, policy *config.Policy) (*envoy_config_route_v3.RouteAction, error) {
	clusterName := GetClusterID(policy)
	// kubernetes requests are sent to the http control plane to be reproxied
	if policy.IsForKubernetes() {
		clusterName = httpCluster
	}
	routeTimeout := getRouteTimeout(options, policy)
	idleTimeout := getRouteIdleTimeout(options, policy)
	maxStreamDuration := getRouteMaxStreamDuration(options, policy)
	prefixRewrite, regexRewrite := getRewriteOptions(policy)
	upgradeConfigs := []*envoy_config_route_v3.RouteAction_UpgradeConfig{
		{
			UpgradeType: httputil.UpgradeTypeWebsocket,
			Enabled:     &wrapperspb.BoolValue{Value: policy.GetAllowWebsockets(options) || policy.IsForKubernetes()},
		},
		{
			UpgradeType: httputil.UpgradeTypeSPDY,
			Enabled:     &wrapperspb.BoolValue{Value: policy.GetAllowSPDY(options) || policy.IsForKubernetes()},
		},
	}
	if policy.IsTCP() {
		uc := &envoy_config_route_v3.RouteAction_UpgradeConfig{
			UpgradeType: httputil.UpgradeTypeConnectTCP,
			Enabled:     &wrapperspb.BoolValue{Value: true},
		}
		if policy.IsTCPUpstream() {
			uc.ConnectConfig = &envoy_config_route_v3.RouteAction_UpgradeConfig_ConnectConfig{}
		}
		upgradeConfigs = append(upgradeConfigs, uc)
	}
	if policy.IsUDP() {
		uc := &envoy_config_route_v3.RouteAction_UpgradeConfig{
			UpgradeType: httputil.UpgradeTypeConnectUDP,
			Enabled:     &wrapperspb.BoolValue{Value: true},
		}
		if policy.IsUDPUpstream() {
			uc.ConnectConfig = &envoy_config_route_v3.RouteAction_UpgradeConfig_ConnectConfig{}
		}
		upgradeConfigs = append(upgradeConfigs, uc)
	}
	for _, upgradeType := range policy.GetAllowUpgrades(options) {
		if !slices.ContainsFunc(upgradeConfigs, func(uc *envoy_config_route_v3.RouteAction_UpgradeConfig) bool {
			return uc.UpgradeType == upgradeType
		}) {
			upgradeConfigs = append(upgradeConfigs, &envoy_config_route_v3.RouteAction_UpgradeConfig{
				UpgradeType: upgradeType,
				Enabled:     wrapperspb.Bool(true),
			})
		}
	}
	action := &envoy_config_route_v3.RouteAction{
		ClusterSpecifier: &envoy_config_route_v3.RouteAction_Cluster{
			Cluster: clusterName,
		},
		UpgradeConfigs:    upgradeConfigs,
		Timeout:           routeTimeout,
		IdleTimeout:       idleTimeout,
		MaxStreamDuration: maxStreamDuration,
		PrefixRewrite:     prefixRewrite,
		RegexRewrite:      regexRewrite,
		HashPolicy: []*envoy_config_route_v3.RouteAction_HashPolicy{
			// hash by the routing key, which is added by authorize.
			{
				PolicySpecifier: &envoy_config_route_v3.RouteAction_HashPolicy_Header_{
					Header: &envoy_config_route_v3.RouteAction_HashPolicy_Header{
						HeaderName: httputil.HeaderPomeriumRoutingKey,
					},
				},
				Terminal: true,
			},
			// if the routing key is missing, hash by a cookie.
			{
				PolicySpecifier: &envoy_config_route_v3.RouteAction_HashPolicy_Cookie_{
					Cookie: getCookieHashPolicy(options),
				},
				Terminal: true,
			},
		},
	}
	setHostRewriteOptions(policy, action)

	return action, nil
}

func mkEnvoyHeader(k, v string) *envoy_config_core_v3.HeaderValueOption {
	return &envoy_config_core_v3.HeaderValueOption{
		Header: &envoy_config_core_v3.HeaderValue{
			Key:   k,
			Value: v,
		},
		AppendAction: envoy_config_core_v3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}

func toEnvoyHeaders(headers map[string]string) []*envoy_config_core_v3.HeaderValueOption {
	var ks []string
	for k := range headers {
		ks = append(ks, k)
	}
	sort.Strings(ks)

	envoyHeaders := make([]*envoy_config_core_v3.HeaderValueOption, 0, len(headers))
	for _, k := range ks {
		envoyHeaders = append(envoyHeaders, mkEnvoyHeader(k, headers[k]))
	}
	return envoyHeaders
}

func mkRouteMatch(policy *config.Policy) *envoy_config_route_v3.RouteMatch {
	match := &envoy_config_route_v3.RouteMatch{}
	switch {
	case policy.IsTCP(), policy.IsUDP():
		match.PathSpecifier = &envoy_config_route_v3.RouteMatch_ConnectMatcher_{
			ConnectMatcher: &envoy_config_route_v3.RouteMatch_ConnectMatcher{},
		}
	case policy.Regex != "":
		match.PathSpecifier = &envoy_config_route_v3.RouteMatch_SafeRegex{
			SafeRegex: &envoy_type_matcher_v3.RegexMatcher{
				Regex: policy.Regex,
			},
		}
	case policy.Path != "":
		match.PathSpecifier = &envoy_config_route_v3.RouteMatch_Path{Path: policy.Path}
	case policy.Prefix != "":
		match.PathSpecifier = &envoy_config_route_v3.RouteMatch_Prefix{Prefix: policy.Prefix}
	default:
		match.PathSpecifier = &envoy_config_route_v3.RouteMatch_Prefix{Prefix: "/"}
	}
	return match
}

func mkRouteMatchForHost(
	options *config.Options,
	policy *config.Policy,
	host string,
) *envoy_config_route_v3.RouteMatch {
	match := mkRouteMatch(policy)
	match.Headers = append(match.Headers, &envoy_config_route_v3.HeaderMatcher{
		Name: ":authority",
		HeaderMatchSpecifier: &envoy_config_route_v3.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher_v3.StringMatcher{
				MatchPattern: &envoy_type_matcher_v3.StringMatcher_SafeRegex{
					SafeRegex: &envoy_type_matcher_v3.RegexMatcher{
						Regex: config.WildcardToRegex(host, options.IsRuntimeFlagSet(config.RuntimeFlagMatchAnyIncomingPort)),
					},
				},
			},
		},
	})
	return match
}

func getRequestHeadersToRemove(options *config.Options, policy *config.Policy) []string {
	requestHeadersToRemove := policy.RemoveRequestHeaders
	if !policy.GetPassIdentityHeaders(options) {
		requestHeadersToRemove = append(requestHeadersToRemove,
			httputil.HeaderPomeriumJWTAssertion,
			httputil.HeaderPomeriumJWTAssertionFor)
		for headerName := range options.JWTClaimsHeaders {
			requestHeadersToRemove = append(requestHeadersToRemove, headerName)
		}
	}
	// remove these headers to prevent a user from re-proxying requests through the control plane
	requestHeadersToRemove = append(
		requestHeadersToRemove,
		httputil.HeaderPomeriumReproxyPolicy,
		httputil.HeaderPomeriumReproxyPolicyHMAC,
	)
	return requestHeadersToRemove
}

func getRouteTimeout(options *config.Options, policy *config.Policy) *durationpb.Duration {
	var routeTimeout *durationpb.Duration
	if policy.UpstreamTimeout != nil {
		routeTimeout = durationpb.New(*policy.UpstreamTimeout)
	} else if shouldDisableStreamIdleTimeout(options, policy) {
		// a non-zero value would conflict with idleTimeout and/or websocket / tcp calls
		routeTimeout = durationpb.New(0)
	} else {
		routeTimeout = durationpb.New(options.DefaultUpstreamTimeout)
	}
	return routeTimeout
}

func getRouteIdleTimeout(options *config.Options, policy *config.Policy) *durationpb.Duration {
	var idleTimeout *durationpb.Duration
	if policy.IdleTimeout != nil {
		idleTimeout = durationpb.New(*policy.IdleTimeout)
	} else if shouldDisableStreamIdleTimeout(options, policy) {
		idleTimeout = durationpb.New(0)
	}
	return idleTimeout
}

func getRouteMaxStreamDuration(options *config.Options, policy *config.Policy) *envoy_config_route_v3.RouteAction_MaxStreamDuration {
	if options.WriteTimeout > 0 {
		// If write_timeout is set in the config it will apply to all routes, so
		// check if the route needs to override this.
		if shouldDisableMaxStreamDuration(options, policy) {
			return &envoy_config_route_v3.RouteAction_MaxStreamDuration{
				MaxStreamDuration: durationpb.New(0),
			}
		}
	}
	return nil
}

func shouldDisableStreamIdleTimeout(options *config.Options, policy *config.Policy) bool {
	return policy.GetAllowWebsockets(options) ||
		policy.IsTCP() ||
		policy.IsUDP() ||
		policy.IsForKubernetes() || // disable for kubernetes so that tailing logs works (#2182)
		policy.IsMCPServer() || // MCP Streamable-HTTP uses long-lived SSE streams that must not be cut
		policy.IsConsoleRoute(options)
}

func shouldDisableMaxStreamDuration(options *config.Options, policy *config.Policy) bool {
	return policy.IsConsoleRoute(options)
}

func getRewriteOptions(policy *config.Policy) (prefixRewrite string, regexRewrite *envoy_type_matcher_v3.RegexMatchAndSubstitute) {
	if policy.PrefixRewrite != "" {
		prefixRewrite = policy.PrefixRewrite
	} else if policy.RegexRewritePattern != "" {
		regexRewrite = &envoy_type_matcher_v3.RegexMatchAndSubstitute{
			Pattern: &envoy_type_matcher_v3.RegexMatcher{
				Regex: policy.RegexRewritePattern,
			},
			Substitution: policy.RegexRewriteSubstitution,
		}
	} else if len(policy.To) > 0 && policy.To[0].URL.Path != "" {
		prefixRewrite = policy.To[0].URL.Path
	}

	return prefixRewrite, regexRewrite
}

func setHostRewriteOptions(policy *config.Policy, action *envoy_config_route_v3.RouteAction) {
	// When Envoy rewrites host/:authority, let it carry the original downstream
	// value forward via X-Forwarded-Host.
	switch {
	case policy.HostRewrite != "":
		action.HostRewriteSpecifier = &envoy_config_route_v3.RouteAction_HostRewriteLiteral{
			HostRewriteLiteral: policy.HostRewrite,
		}
		action.AppendXForwardedHost = shouldAppendXForwardedHost(policy)
	case policy.HostRewriteHeader != "":
		action.HostRewriteSpecifier = &envoy_config_route_v3.RouteAction_HostRewriteHeader{
			HostRewriteHeader: policy.HostRewriteHeader,
		}
		action.AppendXForwardedHost = shouldAppendXForwardedHost(policy)
	case policy.HostPathRegexRewritePattern != "":
		action.HostRewriteSpecifier = &envoy_config_route_v3.RouteAction_HostRewritePathRegex{
			HostRewritePathRegex: &envoy_type_matcher_v3.RegexMatchAndSubstitute{
				Pattern: &envoy_type_matcher_v3.RegexMatcher{
					Regex: policy.HostPathRegexRewritePattern,
				},
				Substitution: policy.HostPathRegexRewriteSubstitution,
			},
		}
		action.AppendXForwardedHost = shouldAppendXForwardedHost(policy)
	case policy.PreserveHostHeader:
		action.HostRewriteSpecifier = &envoy_config_route_v3.RouteAction_AutoHostRewrite{
			AutoHostRewrite: wrapperspb.Bool(false),
		}
		action.AppendXForwardedHost = false
	default:
		action.HostRewriteSpecifier = &envoy_config_route_v3.RouteAction_AutoHostRewrite{
			AutoHostRewrite: wrapperspb.Bool(true),
		}
		action.AppendXForwardedHost = shouldAppendXForwardedHost(policy)
	}
}

func shouldAppendXForwardedHost(policy *config.Policy) bool {
	// Disabling append here prevents Envoy from generating X-Forwarded-Host.
	// RequestHeadersToRemove still strips any client-supplied value separately.
	for _, header := range policy.RemoveRequestHeaders {
		if strings.EqualFold(header, "x-forwarded-host") {
			return false
		}
	}
	return true
}

func isProxyFrontingAuthenticate(options *config.Options, host string) (bool, error) {
	authenticateURL, err := options.GetAuthenticateURL()
	if err != nil {
		return false, err
	}

	if !config.IsAuthenticate(options.Services) && urlMatchesHost(authenticateURL, host) {
		return true, nil
	}

	return false, nil
}

func getRewriteHeadersMetadata(headers []config.RewriteHeader) *structpb.Value {
	if len(headers) == 0 {
		return &structpb.Value{
			Kind: &structpb.Value_ListValue{
				ListValue: new(structpb.ListValue),
			},
		}
	}
	var obj any
	bs, _ := json.Marshal(headers)
	_ = json.Unmarshal(bs, &obj)
	v, _ := structpb.NewValue(obj)
	return v
}

func getCookieHashPolicy(options *config.Options) *envoy_config_route_v3.RouteAction_HashPolicy_Cookie {
	c := new(envoy_config_route_v3.RouteAction_HashPolicy_Cookie)
	c.Name = options.CookieName + "_affinity"
	c.Path = "/"
	c.Ttl = durationpb.New(365 * 24 * time.Hour)
	c.Attributes = []*envoy_config_route_v3.RouteAction_HashPolicy_CookieAttribute{{
		Name: "Secure",
	}}
	if options.CookieSameSite != "" {
		c.Attributes = append(c.Attributes, &envoy_config_route_v3.RouteAction_HashPolicy_CookieAttribute{
			Name:  "SameSite",
			Value: options.CookieSameSite,
		})
	}
	if options.CookieHTTPOnly {
		c.Attributes = append(c.Attributes, &envoy_config_route_v3.RouteAction_HashPolicy_CookieAttribute{
			Name: "HttpOnly",
		})
	}
	return c
}
