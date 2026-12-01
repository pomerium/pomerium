package envoyconfig

import (
	envoy_config_cluster_v3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_extensions_transport_sockets_raw_buffer_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/raw_buffer/v3"
	"google.golang.org/protobuf/proto"

	extensions_initial_metadata "github.com/pomerium/envoy-custom/api/extensions/transport_sockets/initial_metadata"
)

func configureConsoleRouteCluster(cluster *envoy_config_cluster_v3.Cluster) {
	wrapTransportSocket := func(socket *envoy_config_core_v3.TransportSocket) {
		wrappedTypedConfig := &envoy_config_core_v3.TransportSocket_TypedConfig{
			TypedConfig: marshalAny(&extensions_initial_metadata.Config{
				TransportSocket: proto.CloneOf(socket),
				Magic:           []byte{0x37, 0x32, 0x36, 0x31},
			}),
		}
		socket.Name = "pomerium.transport_sockets.initial_metadata"
		socket.ConfigType = wrappedTypedConfig
	}

	if cluster.TransportSocket == nil {
		if len(cluster.TransportSocketMatches) != 0 {
			panic("bug: invalid cluster config: TransportSocketMatches should be empty")
		}
		cluster.TransportSocket = &envoy_config_core_v3.TransportSocket{
			Name: "envoy.transport_sockets.raw_buffer",
			ConfigType: &envoy_config_core_v3.TransportSocket_TypedConfig{
				TypedConfig: marshalAny(&envoy_extensions_transport_sockets_raw_buffer_v3.RawBuffer{}),
			},
		}
		wrapTransportSocket(cluster.TransportSocket)
	} else {
		for i, match := range cluster.TransportSocketMatches {
			wrapTransportSocket(match.TransportSocket)
			if i == 0 {
				// We currently always set cluster.TransportSocket to the first entry in
				// TransportSocketMatches (they should point to the same object)
				if match.TransportSocket != cluster.TransportSocket {
					panic("bug: invalid cluster config: TransportSocket not set")
				}
			}
		}
	}
}
