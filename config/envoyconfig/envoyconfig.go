// Package envoyconfig contains a Builder for building Envoy configuration from Pomerium configuration.
package envoyconfig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	envoy_config_accesslog_v3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	envoy_config_cluster_v3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_listener_v3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_extensions_access_loggers_grpc_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/grpc/v3"
	metadatav3 "github.com/envoyproxy/go-control-plane/envoy/type/metadata/v3"
	envoy_tracing_v3 "github.com/envoyproxy/go-control-plane/envoy/type/tracing/v3"
	"golang.org/x/net/nettest"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/fileutil"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/logfields"
)

var (
	errNoEndpoints           = errors.New("cluster must have endpoints")
	defaultConnectionTimeout = durationpb.New(time.Second * 10)
)

// An Endpoint is a URL with its corresponding Transport Socket.
type Endpoint struct {
	url                url.URL
	transportSocket    *envoy_config_core_v3.TransportSocket
	loadBalancerWeight *wrapperspb.UInt32Value
}

// NewEndpoint creates a new Endpoint.
func NewEndpoint(u *url.URL, ts *envoy_config_core_v3.TransportSocket, weight uint32) Endpoint {
	var w *wrapperspb.UInt32Value
	if weight > 0 {
		w = &wrapperspb.UInt32Value{Value: weight}
	}
	return Endpoint{url: *u, transportSocket: ts, loadBalancerWeight: w}
}

// TransportSocketName return the name for this endpoint.
func (e Endpoint) TransportSocketName() string {
	if e.transportSocket == nil {
		return ""
	}
	h := cryptutil.HashProto(e.transportSocket)
	return "ts-" + strings.ToUpper(new(big.Int).SetBytes(h).Text(36))
}

// newDefaultEnvoyClusterConfig creates envoy cluster with certain default values
func newDefaultEnvoyClusterConfig() *envoy_config_cluster_v3.Cluster {
	return &envoy_config_cluster_v3.Cluster{
		ConnectTimeout:                defaultConnectionTimeout,
		PerConnectionBufferLimitBytes: wrapperspb.UInt32(connectionBufferLimit),
	}
}

func buildAccessLogs(options *config.Options) []*envoy_config_accesslog_v3.AccessLog {
	lvl := options.ProxyLogLevel
	if lvl == "" {
		lvl = options.LogLevel
	}
	if lvl == "" {
		lvl = config.LogLevelDebug
	}

	switch lvl {
	case config.LogLevelTrace, config.LogLevelDebug, config.LogLevelInfo:
	default:
		// don't log access requests for levels > info
		return nil
	}

	var additionalRequestHeaders []string
	for _, field := range options.AccessLogFields {
		if headerName, ok := logfields.GetHeaderField(field); ok {
			additionalRequestHeaders = append(additionalRequestHeaders, httputil.CanonicalHeaderKey(headerName))
		}
	}

	tc := marshalAny(&envoy_extensions_access_loggers_grpc_v3.HttpGrpcAccessLogConfig{
		CommonConfig: &envoy_extensions_access_loggers_grpc_v3.CommonGrpcAccessLogConfig{
			LogName: "ingress-http",
			GrpcService: &envoy_config_core_v3.GrpcService{
				TargetSpecifier: &envoy_config_core_v3.GrpcService_EnvoyGrpc_{
					EnvoyGrpc: &envoy_config_core_v3.GrpcService_EnvoyGrpc{
						ClusterName: "pomerium-control-plane-grpc",
					},
				},
			},
			TransportApiVersion: envoy_config_core_v3.ApiVersion_V3,
			// Create custom tags and add the cluster_stat_name tag from the cluster metadata
			CustomTags: []*envoy_tracing_v3.CustomTag{
				{
					Tag: logfields.ClusterStatNameCustomTag,
					Type: &envoy_tracing_v3.CustomTag_Metadata_{
						Metadata: &envoy_tracing_v3.CustomTag_Metadata{
							Kind: &metadatav3.MetadataKind{
								Kind: &metadatav3.MetadataKind_Cluster_{
									Cluster: &metadatav3.MetadataKind_Cluster{},
								},
							},
							MetadataKey: &metadatav3.MetadataKey{
								Key: logfields.ClusterMetadataNamespace,
								Path: []*metadatav3.MetadataKey_PathSegment{
									{
										Segment: &metadatav3.MetadataKey_PathSegment_Key{
											Key: logfields.ClusterMetadataStatNameKey,
										},
									},
								},
							},
						},
					},
				},
			},
		},
		AdditionalRequestHeadersToLog: additionalRequestHeaders,
	})
	return []*envoy_config_accesslog_v3.AccessLog{{
		Name:       "envoy.access_loggers.http_grpc",
		ConfigType: &envoy_config_accesslog_v3.AccessLog_TypedConfig{TypedConfig: tc},
	}}
}

func buildTCPListenAddresses(
	hostport string,
	defaultPort uint32,
) (mainAddress *envoy_config_core_v3.Address, additionalAddresses []*envoy_config_listener_v3.AdditionalAddress) {
	return buildListenAddresses(envoy_config_core_v3.SocketAddress_TCP, hostport, defaultPort)
}

func buildPipeAddress(path string) *envoy_config_core_v3.Address {
	return &envoy_config_core_v3.Address{
		Address: &envoy_config_core_v3.Address_Pipe{
			Pipe: &envoy_config_core_v3.Pipe{
				Path: path,
			},
		},
	}
}

func buildUDPListenAddresses(
	hostport string,
	defaultPort uint32,
) (mainAddress *envoy_config_core_v3.Address, additionalAddresses []*envoy_config_listener_v3.AdditionalAddress) {
	return buildListenAddresses(envoy_config_core_v3.SocketAddress_UDP, hostport, defaultPort)
}

func buildIPAddressFromURL(src string) (*envoy_config_core_v3.Address, error) {
	u, err := url.Parse(src)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	var protocol envoy_config_core_v3.SocketAddress_Protocol
	switch u.Scheme {
	case "tcp":
		protocol = envoy_config_core_v3.SocketAddress_TCP
	case "udp":
		protocol = envoy_config_core_v3.SocketAddress_UDP
	default:
		return nil, fmt.Errorf("unsupported url scheme: %s", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("must include an IP address: %s", src)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return nil, fmt.Errorf("host must be an IP address: %s", host)
	}
	portStr := u.Port()
	if portStr == "" {
		return nil, fmt.Errorf("must include a port: %s", src)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q: %w", portStr, err)
	}
	if port == 0 {
		return nil, fmt.Errorf("port must be greater than zero: %s", portStr)
	}
	return &envoy_config_core_v3.Address{
		Address: &envoy_config_core_v3.Address_SocketAddress{SocketAddress: &envoy_config_core_v3.SocketAddress{
			Protocol:      protocol,
			Address:       host,
			PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{PortValue: uint32(port)},
		}},
	}, nil
}

func buildListenAddresses(
	protocol envoy_config_core_v3.SocketAddress_Protocol,
	hostport string,
	defaultPort uint32,
) (mainAddress *envoy_config_core_v3.Address, additionalAddresses []*envoy_config_listener_v3.AdditionalAddress) {
	host, strport, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		strport = fmt.Sprint(defaultPort)
	}
	port := defaultPort
	if p, err := strconv.ParseUint(strport, 10, 32); err == nil {
		port = uint32(p)
	}
	if host == "" {
		if nettest.SupportsIPv6() {
			host = "::"
		} else {
			host = "0.0.0.0"
		}
	}

	mainAddress = &envoy_config_core_v3.Address{
		Address: &envoy_config_core_v3.Address_SocketAddress{
			SocketAddress: &envoy_config_core_v3.SocketAddress{
				Protocol:      protocol,
				Address:       host,
				PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{PortValue: port},
			},
		},
	}

	// if we are binding all addresses in ipv6 also bind all addresses in ipv4
	if host == "::" {
		additionalAddresses = append(additionalAddresses, &envoy_config_listener_v3.AdditionalAddress{
			Address: &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Protocol:      protocol,
						Address:       "0.0.0.0",
						PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{PortValue: port},
					},
				},
			},
		})
	} else if addr, err := netip.ParseAddr(host); err == nil && addr.Is4In6() {
		// if this is an ipv4 in ipv6 addresses, also bind the ipv4 address
		additionalAddresses = append(additionalAddresses, &envoy_config_listener_v3.AdditionalAddress{
			Address: &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Protocol:      protocol,
						Address:       addr.Unmap().String(),
						PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{PortValue: port},
					},
				},
			},
		})
	}

	return mainAddress, additionalAddresses
}

var rootCABundle struct {
	sync.Once
	value string
}

func getRootCertificateAuthority(ctx context.Context) (string, error) {
	rootCABundle.Do(func() {
		// from https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl#arch-overview-ssl-enabling-verification
		knownRootLocations := []string{
			"/etc/ssl/certs/ca-certificates.crt",
			"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			"/etc/pki/tls/certs/ca-bundle.crt",
			"/etc/ssl/ca-bundle.pem",
			"/usr/local/etc/ssl/cert.pem",
			"/etc/ssl/cert.pem",
		}
		for _, path := range knownRootLocations {
			if _, err := os.Stat(path); err == nil {
				rootCABundle.value = path
				break
			}
		}
		if rootCABundle.value == "" {
			log.Ctx(ctx).Error().Strs("known-locations", knownRootLocations).
				Msgf("no root certificates were found in any of the known locations")
		} else {
			log.Ctx(ctx).Info().Msgf("using %s as the system root certificate authority bundle", rootCABundle.value)
		}
	})
	if rootCABundle.value == "" {
		return "", fmt.Errorf("root certificates not found")
	}
	return rootCABundle.value, nil
}

func getCombinedCertificateAuthority(ctx context.Context, cfg *config.Config) ([]byte, error) {
	rootFile, err := getRootCertificateAuthority(ctx)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	if err := fileutil.CopyFileUpTo(&buf, rootFile, 5<<20); err != nil {
		return nil, fmt.Errorf("error reading root certificates: %w", err)
	}
	buf.WriteRune('\n')

	all, err := cfg.AllCertificateAuthoritiesPEM()
	if err != nil {
		return nil, fmt.Errorf("get all CA: %w", err)
	}
	buf.Write(all)

	return buf.Bytes(), nil
}

func getGrpcClientTimeout(cfg *config.Config) *durationpb.Duration {
	if cfg.Options.GRPCClientTimeout != 0 {
		return durationpb.New(cfg.Options.GRPCClientTimeout)
	}
	return durationpb.New(30 * time.Second)
}

func marshalAny(msg proto.Message) *anypb.Any {
	data := new(anypb.Any)
	_ = anypb.MarshalFrom(data, msg, proto.MarshalOptions{
		AllowPartial:  true,
		Deterministic: true,
	})
	return data
}

// parseAddress parses a string address into an envoy address.
func parseAddress(raw string) (*envoy_config_core_v3.Address, error) {
	if host, portstr, err := net.SplitHostPort(raw); err == nil {
		if host == "localhost" {
			host = "127.0.0.1"
		}

		if port, err := strconv.ParseUint(portstr, 10, 32); err == nil {
			return &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Address: host,
						PortSpecifier: &envoy_config_core_v3.SocketAddress_PortValue{
							PortValue: uint32(port),
						},
					},
				},
			}, nil
		}
	}
	return nil, fmt.Errorf("unknown address format: %s", raw)
}
