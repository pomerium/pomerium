package mcp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// ErrSSRFBlocked is returned when a request is blocked by SSRF protection.
var ErrSSRFBlocked = errors.New("ssrf protection")

// nat64WellKnownPrefix is the prefix DNS64 uses to map public IPv4 hosts into
// IPv6 (RFC 6052). The IPv4 address is embedded in the last four bytes.
var nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// ipv6GlobalUnicast is the only IPv6 range IANA has allocated for global unicast.
var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

// specialPrefixes are ranges that are not public unicast destinations, but which
// the netip.Addr predicates don't report. IPv6 ranges outside ipv6GlobalUnicast
// are always blocked, so they don't need to be listed.
var specialPrefixes = []netip.Prefix{
	// IPv4
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network" (RFC 791)
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space, CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation (RFC 5737)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // documentation (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved and broadcast (RFC 1112, RFC 919)

	// IPv6
	netip.MustParsePrefix("2001::/32"),     // Teredo, embeds an IPv4 address (RFC 4380)
	netip.MustParsePrefix("2001:db8::/32"), // documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),     // 6to4, embeds an IPv4 address (RFC 3056)
}

// isInternalOrSpecial returns true if the IP address is private, loopback, link-local,
// multicast, or otherwise not a public unicast address.
func isInternalOrSpecial(ip netip.Addr) bool {
	// A prefix never contains an address with a zone, so the zone has to be
	// removed for the prefix checks to apply.
	ip = ip.Unmap().WithZone("")

	// On a network that uses DNS64, every IPv4-only host resolves to an address
	// in this prefix, so check the embedded address instead of blocking them all.
	if nat64WellKnownPrefix.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:]))
	}

	return !ip.IsValid() ||
		ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		(ip.Is6() && !ipv6GlobalUnicast.Contains(ip)) ||
		slices.ContainsFunc(specialPrefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// resolveAndValidate resolves a hostname to IP addresses and returns the first
// non-internal address. Returns an error if all resolved IPs are internal/special
// or if the hostname is an IP literal pointing to an internal address.
func resolveAndValidate(ctx context.Context, host string) (netip.Addr, error) {
	// If host is an IP literal, check it directly.
	if ip, err := netip.ParseAddr(host); err == nil {
		if isInternalOrSpecial(ip) {
			return netip.Addr{}, fmt.Errorf("%w: blocked IP literal %s", ErrSSRFBlocked, ip)
		}
		return ip, nil
	}

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}

	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		if !isInternalOrSpecial(ip) {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: all resolved IPs for %q are internal", ErrSSRFBlocked, host)
}

// httpsOnlyTransport wraps an http.RoundTripper to enforce HTTPS-only requests.
type httpsOnlyTransport struct {
	base http.RoundTripper
}

func (t *httpsOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "https" {
		return nil, fmt.Errorf("%w: only https is allowed", ErrSSRFBlocked)
	}
	return t.base.RoundTrip(req)
}

// ssrfSafeClient returns a process-wide SSRF-safe client, so that its
// connections are reused across handlers.
var ssrfSafeClient = sync.OnceValue(newSSRFSafeClient)

// newSSRFSafeClient creates an *http.Client that enforces HTTPS-only requests,
// blocks connections to private/loopback/internal IP addresses, and refuses
// to follow HTTP redirects.
//
// Redirects are blocked because the OAuth metadata specs (RFC 8414 §3.2,
// RFC 9728 §3.2) require a successful response to use 200 OK. Following
// redirects would also undermine SSRF protection by allowing an attacker-
// controlled endpoint to bounce requests to internal services.
func newSSRFSafeClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy:                 nil, // disable proxy to prevent bypass
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}

			ip, err := resolveAndValidate(ctx, host)
			if err != nil {
				return nil, err
			}

			rawConn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err != nil {
				return nil, err
			}

			cfg := &tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: host,
			}

			tlsConn := tls.Client(rawConn, cfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		},
	}

	return &http.Client{
		Transport: &httpsOnlyTransport{base: transport},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// OAuth metadata specs (RFC 8414 §3.2, RFC 9728 §3.2) require 200 OK
			// for successful responses. Redirects should not be followed for
			// metadata fetches; they also represent an SSRF amplification vector.
			return fmt.Errorf("%w: redirects are not allowed", ErrSSRFBlocked)
		},
		Timeout: 30 * time.Second,
	}
}
