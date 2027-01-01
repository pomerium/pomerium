package envoyconfig

import (
	"encoding/hex"
	"net/url"
	"strings"
	"testing"

	envoy_config_cluster_v3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func TestEndpoint_TransportSocketName(t *testing.T) {
	t.Parallel()

	assert.Empty(t, NewEndpoint(new(url.URL), nil, 1).TransportSocketName())

	tsTLS := &envoy_config_core_v3.TransportSocket{Name: "tls"}
	tsLeadingZero := &envoy_config_core_v3.TransportSocket{Name: "tls-265"}
	require.Equal(t, byte(0), cryptutil.HashProto(tsLeadingZero)[0], "fixture should have a leading zero byte")

	nameTLS := NewEndpoint(new(url.URL), tsTLS, 1).TransportSocketName()
	nameLeadingZero := NewEndpoint(new(url.URL), tsLeadingZero, 1).TransportSocketName()

	assert.Equal(t, "ts-"+hex.EncodeToString(cryptutil.HashProto(tsTLS)), nameTLS)
	assert.Len(t, nameTLS, len("ts-")+64)
	assert.True(t, strings.HasPrefix(nameLeadingZero, "ts-00"))
	assert.Equal(t, nameTLS, NewEndpoint(new(url.URL), &envoy_config_core_v3.TransportSocket{Name: "tls"}, 2).TransportSocketName())
	assert.NotEqual(t, nameTLS, nameLeadingZero)
}

func TestBuilder_buildCluster_TransportSocketMatching(t *testing.T) {
	t.Parallel()

	b := New("local-connect", "local-grpc", "local-http", "local-debug", "local-metrics", nil, true)
	assertMatches := func(endpoints []Endpoint, wantSockets []string, wantUnique int) {
		t.Helper()
		cluster := newDefaultEnvoyClusterConfig()
		require.NoError(t, b.buildCluster(cluster, "multi-ts", endpoints, upstreamProtocolAuto, config.DNSOptions{}, Keepalive(false)))
		require.Len(t, cluster.GetTransportSocketMatches(), wantUnique)

		matchesByName := make(map[string]*envoy_config_cluster_v3.Cluster_TransportSocketMatch, wantUnique)
		for _, m := range cluster.GetTransportSocketMatches() {
			matchesByName[m.GetName()] = m
			assert.True(t, m.GetMatch().GetFields()[m.GetName()].GetBoolValue())
		}
		lbEndpoints := cluster.GetLoadAssignment().GetEndpoints()[0].GetLbEndpoints()
		require.Len(t, lbEndpoints, len(wantSockets))
		for i, lbe := range lbEndpoints {
			fields := lbe.GetMetadata().GetFilterMetadata()["envoy.transport_socket_match"].GetFields()
			require.Len(t, fields, 1)
			for key, val := range fields {
				assert.True(t, val.GetBoolValue())
				require.Contains(t, matchesByName, key)
				assert.Equal(t, wantSockets[i], matchesByName[key].GetTransportSocket().GetName())
			}
		}
	}

	epA1 := NewEndpoint(mustParseURL(t, "https://a1.example.com"), &envoy_config_core_v3.TransportSocket{Name: "tls-a"}, 1)
	epB := NewEndpoint(mustParseURL(t, "https://b.example.com"), &envoy_config_core_v3.TransportSocket{Name: "tls-b"}, 1)
	epA2 := NewEndpoint(mustParseURL(t, "https://a2.example.com"), &envoy_config_core_v3.TransportSocket{Name: "tls-a"}, 1)
	assertMatches([]Endpoint{epA1, epB, epA2}, []string{"tls-a", "tls-b", "tls-a"}, 2)

	// Reload with updated transport socket config updates matches and metadata atomically in the cluster.
	epC := NewEndpoint(mustParseURL(t, "https://a1.example.com"), &envoy_config_core_v3.TransportSocket{Name: "tls-c"}, 1)
	assertMatches([]Endpoint{epC, epB}, []string{"tls-c", "tls-b"}, 2)
}
