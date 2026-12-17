package routeindex

import (
	"net/url"
	"strings"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/urlutil"
)

type Lookup struct {
	nonWildcardRoutes map[string][]*config.Policy
	wildcardRoutes    []*config.Policy
}

// New indexes all routes in o, preserving route order within each host.
func New(o *config.Options) *Lookup {
	l := &Lookup{
		nonWildcardRoutes: make(map[string][]*config.Policy),
		wildcardRoutes:    make([]*config.Policy, 0),
	}
	for r := range o.GetAllPolicies() {
		fromURL, err := urlutil.ParseAndValidateURL(r.From)
		if err != nil {
			// Config validation is performed separately, so this branch should
			// never be hit in practice.
			continue
		}

		// TODO: refactor out a helper method to keep this in sync with the envoyconfig code
		host := fromURL.Host
		if strings.Contains(host, "*") {
			l.wildcardRoutes = append(l.wildcardRoutes, r)
		} else {
			l.nonWildcardRoutes[host] = append(l.nonWildcardRoutes[host], r)
		}
	}
	return l
}

type MatchOptions struct {
	StripPort bool
	IgnoreSSH bool
	IgnoreTCP bool
	IgnoreUDP bool
}

// Match returns the first route matching u, or nil. Wildcard routes are only
// scanned when no non-wildcard route has u's host.
func (l *Lookup) Match(u *url.URL, opts MatchOptions) *config.Policy {
	routes := l.wildcardRoutes
	if r, ok := l.nonWildcardRoutes[u.Host]; ok {
		routes = r
	}
	reqURL := asRequestURL(u)
	for _, r := range routes {
		if (opts.IgnoreSSH && r.IsSSH()) ||
			(opts.IgnoreTCP && r.IsTCP()) ||
			(opts.IgnoreUDP && r.IsUDP()) {
			continue
		}
		if r.Matches(reqURL, opts.StripPort) {
			return r
		}
	}
	return nil
}

func asRequestURL(u *url.URL) *url.URL {
	if u.Path != "" {
		return u
	}
	c := *u
	c.Path = "/"
	return &c
}
