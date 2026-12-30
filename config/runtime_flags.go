package config

import (
	"maps"
)

var (
	// RuntimeFlagAddExtraMetricsLabels enables adding extra labels to metrics (host and installation id)
	RuntimeFlagAddExtraMetricsLabels = runtimeFlag("add_extra_metrics_labels", true)

	// RuntimeFlagAllowAnySignOutRedirectURI allows arbitrary sign-out redirects.
	RuntimeFlagAllowAnySignOutRedirectURI = runtimeFlag("allow_any_sign_out_redirect_uri", false)

	// RuntimeFlagAuthorizeUseSyncedData enables synced data for querying the databroker for
	// certain types of data.
	RuntimeFlagAuthorizeUseSyncedData = runtimeFlag("authorize_use_synced_data", true)

	// RuntimeFlagConfigHotReload enables the hot-reloading mechanism for the config file
	// and any other files referenced within it
	RuntimeFlagConfigHotReload = runtimeFlag("config_hot_reload", true)

	// RuntimeFlagDebugAdminEndpoints enables the admin endpoints for the debug listener.
	RuntimeFlagDebugAdminEndpoints = runtimeFlag("debug_admin_endpoints", false)

	// RuntimeFlagEnvoyResourceManager enables Envoy overload settings based on
	// process cgroup limits (Linux only).
	RuntimeFlagEnvoyResourceManager = runtimeFlag("envoy_resource_manager", true)

	// RuntimeFlagGRPCDatabrokerKeepalive enables gRPC keepalive to the databroker service
	RuntimeFlagGRPCDatabrokerKeepalive = runtimeFlag("grpc_databroker_keepalive", true)

	// RuntimeFlagMatchAnyIncomingPort enables ignoring the incoming port when matching routes
	RuntimeFlagMatchAnyIncomingPort = runtimeFlag("match_any_incoming_port", true)

	// RuntimeFlagMCP enables the MCP services for the authorize service
	RuntimeFlagMCP = runtimeFlag("mcp", true)

	// RuntimeFlagMCPDynamicClientRegistration enables Dynamic Client Registration as an authorization
	// method for upstream MCP servers
	RuntimeFlagMCPDynamicClientRegistration = runtimeFlag("mcp_dynamic_client_registration", false)

	// RuntimeFlagPolicyCEL allows policies with CEL to be saved in the databroker.
	// Turn it on once every proxy that reads the databroker can evaluate CEL: an
	// older proxy refuses every request to a route with such a policy.
	RuntimeFlagPolicyCEL = runtimeFlag("policy_cel", false)

	// RuntimeFlagPolicyCompareWithOPA lets OPA decide every route that has no CEL,
	// and logs each request where the policy engine disagrees and each policy it
	// cannot load.
	RuntimeFlagPolicyCompareWithOPA = runtimeFlag("policy_compare_with_opa", false)

	// RuntimeFlagPomeriumJWTEndpoint enables the /.pomerium/jwt endpoint, for retrieving
	// signed user info claims from an upstream single-page web application. This endpoint
	// is deprecated pending removal in a future release, but this flag allows a temporary
	// opt-out from the deprecation.
	RuntimeFlagPomeriumJWTEndpoint = runtimeFlag("pomerium_jwt_endpoint", false)

	// RuntimeFlagProductAnalytics enables product analytic collection
	RuntimeFlagProductAnalytics = runtimeFlag("product_analytics", true)

	// RuntimeFlagRefreshSessionAtIDTokenExpiration changes the identity manager session refresh
	// timing to also take into account the ID token expiration time.
	RuntimeFlagRefreshSessionAtIDTokenExpiration = runtimeFlag("refresh_session_at_id_token_expiration", true)

	// RuntimeFlagRoutesPortal enables the web-based routes portal dashboard
	RuntimeFlagRoutesPortal = runtimeFlag("routes_portal", true)

	// RuntimeFlagSetEnvoyConcurrencyToGoMaxProcs sets the envoy concurrency option to GOMAXPROCS.
	RuntimeFlagSetEnvoyConcurrencyToGoMaxProcs = runtimeFlag("set_envoy_concurrency_to_go_max_procs", true)

	// RuntimeFlagSSHAllowDirectTcpip allows downstream clients to open 'direct-tcpip'
	// channels (jump host mode)
	RuntimeFlagSSHAllowDirectTcpip = runtimeFlag("ssh_allow_direct_tcpip", false)

	// RuntimeFlagSSHRoutesPortal enables the SSH routes portal
	RuntimeFlagSSHRoutesPortal = runtimeFlag("ssh_routes_portal", false)

	// RuntimeFlagSSHUpstreamTunnel enables SSH upstream tunnel support
	RuntimeFlagSSHUpstreamTunnel = runtimeFlag("ssh_upstream_tunnel", false)

	// RuntimeFlagTailscale enables integration with Tailscale.
	RuntimeFlagTailscale = runtimeFlag("tailscale", false)
)

// RuntimeFlag is a runtime flag that can flip on/off certain features
type RuntimeFlag string

// RuntimeFlags is a map of runtime flags
type RuntimeFlags map[RuntimeFlag]bool

func runtimeFlag(txt string, def bool) RuntimeFlag {
	key := RuntimeFlag(txt)
	defaultRuntimeFlags[key] = def
	return key
}

var defaultRuntimeFlags = map[RuntimeFlag]bool{}

func DefaultRuntimeFlags() RuntimeFlags {
	return maps.Clone(defaultRuntimeFlags)
}
