package mcp

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pomerium/pomerium/internal/mcp/spec/mcpauthsec"
	"github.com/pomerium/pomerium/internal/testutil/spectest"
)

func TestIsInternalOrSpecial(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		ip       string
		expected bool
	}{
		// Private ranges (RFC 1918)
		{"10.0.0.1", "10.0.0.1", true},
		{"172.16.0.1", "172.16.0.1", true},
		{"192.168.1.1", "192.168.1.1", true},

		// Loopback
		{"loopback v4", "127.0.0.1", true},
		{"loopback v6", "::1", true},

		// Link-local
		{"link-local v4", "169.254.1.1", true},
		{"link-local v6", "fe80::1", true},

		// Multicast
		{"multicast v4", "224.0.0.1", true},
		{"multicast v6", "ff02::1", true},

		// Unspecified
		{"unspecified v4", "0.0.0.0", true},
		{"unspecified v6", "::", true},

		// IPv6 ULA
		{"ULA", "fd00::1", true},

		// v4-mapped v6 private
		{"v4-mapped private", "::ffff:10.0.0.1", true},
		{"v4-mapped loopback", "::ffff:127.0.0.1", true},

		// IPv4 ranges the netip predicates don't cover
		{"this network", "0.1.2.3", true},
		{"CGNAT first", "100.64.0.0", true},
		{"CGNAT metadata service", "100.100.100.200", true},
		{"CGNAT last", "100.127.255.255", true},
		{"below CGNAT", "100.63.255.255", false},
		{"above CGNAT", "100.128.0.0", false},
		{"protocol assignments", "192.0.0.192", true},
		{"documentation v4 1", "192.0.2.1", true},
		{"documentation v4 2", "198.51.100.1", true},
		{"documentation v4 3", "203.0.113.1", true},
		{"benchmarking first", "198.18.0.0", true},
		{"benchmarking last", "198.19.255.255", true},
		{"above benchmarking", "198.20.0.0", false},
		{"reserved", "240.0.0.1", true},
		{"broadcast", "255.255.255.255", true},
		{"v4-mapped CGNAT", "::ffff:100.64.0.1", true},

		// NAT64 is judged by the embedded IPv4 address
		{"NAT64 loopback", "64:ff9b::127.0.0.1", true},
		{"NAT64 link-local", "64:ff9b::169.254.169.254", true},
		{"NAT64 private", "64:ff9b::10.0.0.1", true},
		{"NAT64 CGNAT", "64:ff9b::100.100.100.200", true},
		{"NAT64 unspecified", "64:ff9b::", true},
		{"NAT64 public", "64:ff9b::8.8.8.8", false},
		{"NAT64 local-use", "64:ff9b:1::169.254.169.254", true},
		{"NAT64 local-use public", "64:ff9b:1::8.8.8.8", true},

		// Other IPv6 forms that embed an IPv4 address
		{"6to4 loopback", "2002:7f00:1::", true},
		{"6to4 link-local", "2002:a9fe:a9fe::1", true},
		{"6to4 private", "2002:a00:1::1", true},
		{"Teredo", "2001:0:4136:e378:8000:63bf:3fff:fdd2", true},
		{"v4-compatible link-local", "::169.254.169.254", true},
		{"v4-translated link-local", "::ffff:0:169.254.169.254", true},

		// Other IPv6 ranges
		{"documentation v6", "2001:db8::1", true},
		{"site-local", "fec0::1", true},
		{"discard-only", "100::1", true},
		{"segment routing", "5f00::1", true},
		{"below global unicast", "1fff:ffff::1", true},
		{"global unicast first", "2000::", false},
		{"global unicast last", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false},
		{"above global unicast", "4000::", true},

		// A zone must not hide an address from the checks
		{"NAT64 with zone", "64:ff9b::169.254.169.254%eth0", true},
		{"6to4 with zone", "2002:a9fe:a9fe::1%eth0", true},

		// Public addresses
		{"public v6 next to Teredo", "2001:4860:4860::8888", false},
		{"public v4", "8.8.8.8", false},
		{"public v4 2", "1.1.1.1", false},
		{"public v6", "2607:f8b0:4004:800::200e", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spectest.Covers(t, mcpauthsec.ASFetchingMetadataConsiderServer)
			ip := netip.MustParseAddr(tc.ip)
			assert.Equal(t, tc.expected, isInternalOrSpecial(ip))
		})
	}
}

func TestResolveAndValidateIPLiteral(t *testing.T) {
	t.Parallel()

	for _, host := range []string{
		"100.100.100.200",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b::a9fe:a9fe%eth0",
		"2002:a9fe:a9fe::1",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2",
	} {
		_, err := resolveAndValidate(t.Context(), host)
		assert.ErrorIs(t, err, ErrSSRFBlocked, host)
	}

	// The NAT64 address itself is dialed, not the IPv4 address embedded in it.
	ip, err := resolveAndValidate(t.Context(), "64:ff9b::808:808")
	assert.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("64:ff9b::808:808"), ip)
}
