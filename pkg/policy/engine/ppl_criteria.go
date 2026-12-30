package engine

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/webauthnutil"
)

func constant(v value, reason criteria.Reason) compileCriterion {
	return func(string, parser.Value) (criterion, error) {
		return func(*Facts) outcome { return outcome{value: v, reasons: []criteria.Reason{reason}} }, nil
	}
}

func requestString(get func(*Request) string, pass, fail criteria.Reason) compileCriterion {
	return func(_ string, data parser.Value) (criterion, error) {
		m, err := compileStringMatcher(data)
		return func(f *Facts) outcome { return result(m(get(f.req)), pass, fail) }, err
	}
}

// forUser is the result of a criterion about the user. If it fails and nobody is
// signed in, signing in could change it. If we cannot tell who it is, nor can we
// tell whether it fails.
func forUser(f *Facts, ok bool, pass, fail criteria.Reason) outcome {
	if !ok && f.identity().status == StatusUnavailable {
		return unavailable()
	}
	if !ok && !f.signedIn() {
		fail = criteria.ReasonUserUnauthenticated
	}
	return result(ok, pass, fail)
}

func compileAuthenticatedUser(string, parser.Value) (criterion, error) {
	return func(f *Facts) outcome {
		return forUser(f, f.identity().userID != "", criteria.ReasonUserOK, criteria.ReasonUserUnauthorized)
	}, nil
}

func compileUser(_ string, data parser.Value) (criterion, error) {
	m, err := compileTextMatcher(data)
	return func(f *Facts) outcome {
		id := f.identity().userID
		return forUser(f, id != "" && m(id), criteria.ReasonUserOK, criteria.ReasonUserUnauthorized)
	}, err
}

func compileEmail(_ string, data parser.Value) (criterion, error) {
	m, err := compileStringMatcher(data)
	return func(f *Facts) outcome {
		email, status := f.email()
		if status == StatusUnavailable {
			return unavailable()
		}
		return forUser(f, m(email), criteria.ReasonEmailOK, criteria.ReasonEmailUnauthorized)
	}, err
}

func compileDomain(_ string, data parser.Value) (criterion, error) {
	m, err := compileTextMatcher(data)
	return func(f *Facts) outcome {
		email, status := f.email()
		if status == StatusUnavailable {
			return unavailable()
		}
		domain, ok, status := domainOf(email)
		if status == StatusUnavailable {
			return outcome{value: unknown, reasons: []criteria.Reason{criteria.ReasonDomainUnauthorized}}
		}
		return forUser(f, ok && m(domain), criteria.ReasonDomainOK, criteria.ReasonDomainUnauthorized)
	}, err
}

func compileGroups(_ string, data parser.Value) (criterion, error) {
	m, err := compileListMatcher(data)
	return func(f *Facts) outcome {
		du, status := f.directoryUser()
		if status == StatusUnavailable {
			return unavailable()
		}
		return forUser(f, du != nil && m(du.GetFields()["group_ids"].AsInterface()), criteria.ReasonGroupsOK, criteria.ReasonGroupsUnauthorized)
	}, err
}

func compileClaim(subPath string, data parser.Value) (criterion, error) {
	m, err := compileListMatcher(data)
	return func(f *Facts) outcome {
		claims, status := f.claims()
		if status == StatusUnavailable {
			return unavailable()
		}
		v, _ := path(claims, subPath)
		return forUser(f, m(v), criteria.ReasonClaimOK, criteria.ReasonClaimUnauthorized)
	}, err
}

func compileSSHUsernameMatchesClaim(_ string, data parser.Value) (criterion, error) {
	name, ok := data.(parser.String)
	if !ok {
		return nil, fmt.Errorf("expected string value, got: %T", data)
	}
	return func(f *Facts) outcome {
		claims, status := f.claims()
		if status == StatusUnavailable {
			return unavailable()
		}
		v, _ := path(claims, string(name))
		matches := slices.Contains(elements(v), any(f.req.SSH.Username))
		return forUser(f, matches, criteria.ReasonSSHUsernameOK, criteria.ReasonSSHUsernameUnauthorized)
	}, nil
}

func compileSSHUsernameMatchesEmail(string, parser.Value) (criterion, error) {
	return func(f *Facts) outcome {
		email, status := f.email()
		if status == StatusUnavailable {
			return unavailable()
		}
		s, ok := email.(string)
		local, _, _ := strings.Cut(s, "@")
		return forUser(f, ok && local == f.req.SSH.Username, criteria.ReasonSSHUsernameOK, criteria.ReasonSSHUsernameUnauthorized)
	}, nil
}

func compileSSHAccessRequestApproved(string, parser.Value) (criterion, error) {
	return func(f *Facts) outcome {
		return result(f.req.SSH.AccessRequestApproved, criteria.ReasonSSHAccessRequestOK, criteria.ReasonSSHAccessRequestRequired)
	}, nil
}

// parseEach parses a string or an array of strings.
func parseEach[T any](data parser.Value, parse func(string) (T, error)) ([]T, error) {
	list, ok := data.(parser.Array)
	if !ok {
		list = parser.Array{data}
	}
	out := make([]T, len(list))
	for i, v := range list {
		s, ok := v.(parser.String)
		if !ok {
			return nil, fmt.Errorf("expected a string or array of strings, got: %T", v)
		}
		var err error
		if out[i], err = parse(string(s)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseAuthorizedKey(s string) ([]byte, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s)) //nolint:dogsled
	if err != nil {
		return nil, err
	}
	return key.Marshal(), nil
}

func containsKey(keys [][]byte, key []byte) bool {
	return slices.ContainsFunc(keys, func(k []byte) bool { return bytes.Equal(k, key) })
}

func compileSSHPublicKey(_ string, data parser.Value) (criterion, error) {
	keys, err := parseEach(data, parseAuthorizedKey)
	return func(f *Facts) outcome {
		return result(containsKey(keys, f.req.SSH.PublicKey), criteria.ReasonSSHPublickeyOK, criteria.ReasonSSHPublickeyUnauthorized)
	}, err
}

func compileSSHCA(_ string, data parser.Value) (criterion, error) {
	keys, err := parseEach(data, parseAuthorizedKey)
	return func(f *Facts) outcome {
		return result(signedBy(f.req, keys), criteria.ReasonSSHPublickeyOK, criteria.ReasonSSHPublickeyUnauthorized)
	}, err
}

type principal struct {
	ssh.ConnMetadata
	name string
}

func (p principal) User() string { return p.name }

// signedBy reports whether the key is a certificate for the username, valid now
// and signed by one of the authorities.
func signedBy(req *Request, authorities [][]byte) bool {
	key, err := ssh.ParsePublicKey(req.SSH.PublicKey)
	if err != nil {
		return false
	}
	cert, ok := key.(*ssh.Certificate)
	if !ok {
		return false
	}
	checker := ssh.CertChecker{
		Clock:           func() time.Time { return req.Now },
		IsUserAuthority: func(ca ssh.PublicKey) bool { return containsKey(authorities, ca.Marshal()) },
	}
	_, err = checker.Authenticate(principal{name: req.SSH.Username}, cert)
	return err == nil
}

func compileCORSPreflight(string, parser.Value) (criterion, error) {
	return func(f *Facts) outcome {
		h := &f.req.HTTP
		ok := h.Method == http.MethodOptions && h.Headers["Access-Control-Request-Method"] != "" && h.Headers["Origin"] != ""
		return result(ok, criteria.ReasonCORSRequest, criteria.ReasonNonCORSRequest)
	}, nil
}

func compileMCPTool(_ string, data parser.Value) (criterion, error) {
	m, err := compileStringMatcher(data)
	return func(f *Facts) outcome {
		mcp := &f.req.MCP
		if mcp.Method != "tools/call" {
			return result(false, "", criteria.ReasonMCPNotAToolCall)
		}
		return result(mcp.ToolCall && m(mcp.Tool), criteria.ReasonMCPToolMatch, criteria.ReasonMCPToolNoMatch)
	}, err
}

func compileInvalidClientCertificate(string, parser.Value) (criterion, error) {
	return func(f *Facts) outcome {
		problem := f.certificateProblem()
		return result(problem != "", problem, criteria.ReasonValidClientCertificate)
	}, nil
}

// parsePrefix parses an address or a CIDR range.
func parsePrefix(s string) (*net.IPNet, error) {
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("expected IP or CIDR range, got: %q", s)
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(len(ip)*8, len(ip)*8)}, nil
}

func compileSourceIP(_ string, data parser.Value) (criterion, error) {
	nets, err := parseEach(data, parsePrefix)
	return func(f *Facts) outcome {
		ip := net.ParseIP(f.req.HTTP.IP)
		ok := slices.ContainsFunc(nets, func(n *net.IPNet) bool { return n.Contains(ip) })
		return result(ok, criteria.ReasonSourceIPOK, criteria.ReasonSourceIPUnauthorized)
	}, err
}

func compileDevice(_ string, data parser.Value) (criterion, error) {
	obj, ok := data.(parser.Object)
	if !ok {
		return nil, fmt.Errorf("expected object for device criterion, got: %T", data)
	}
	typ := webauthnutil.DefaultDeviceType
	var checks []func(deviceFacts) bool
	for _, op := range slices.Sorted(maps.Keys(obj)) {
		v := obj[op]
		s, isString := v.(parser.String)
		switch op {
		case "approved":
			if obj.Truthy(op) || obj.Falsy(op) {
				want := obj.Truthy(op)
				checks = append(checks, func(d deviceFacts) bool { return (d.enrollment.GetApprovedBy() != "") == want })
			}
		case "is":
			if !isString {
				return nil, fmt.Errorf("expected string for device criterion is operator, got %T", v)
			}
			checks = append(checks, func(d deviceFacts) bool {
				return d.credential.GetId() != "" && d.credential.GetId() == string(s)
			})
		case "type":
			if !isString {
				return nil, fmt.Errorf("expected string for device criterion type operator, got %T", v)
			}
			typ = string(s)
			checks = append(checks, func(d deviceFacts) bool { return d.credential.GetId() != "" })
		default:
			return nil, fmt.Errorf("unexpected field in device criterion: %s", op)
		}
	}
	matches := every(checks)
	return func(f *Facts) outcome {
		d := f.device(typ)
		if d.status == StatusUnavailable {
			return unavailable()
		}
		fail := criteria.Reason(criteria.ReasonDeviceUnauthorized)
		if !f.signedIn() {
			fail = criteria.ReasonUserUnauthenticated
		} else if !d.registered() {
			fail = criteria.ReasonDeviceUnauthenticated
		}
		out := result(matches(d), criteria.ReasonDeviceOK, fail)
		out.deviceType = typ
		return out
	}, nil
}

func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func spkiHash(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func uriStrings(cert *x509.Certificate) []string {
	uris := make([]string, len(cert.URIs))
	for i, u := range cert.URIs {
		uris[i] = u.String()
	}
	return uris
}

func compileClientCertificate(_ string, data parser.Value) (criterion, error) {
	obj, ok := data.(parser.Object)
	if !ok {
		return nil, fmt.Errorf("expected object for certificate matcher, got: %T", data)
	}
	var checks []func(*x509.Certificate) bool
	anySAN := func(names func(*x509.Certificate) []string, data parser.Value) error {
		// each operator may select a different name
		ops, ok := data.(parser.Object)
		if !ok {
			ops = parser.Object{"is": data}
		}
		for _, op := range slices.Sorted(maps.Keys(ops)) {
			if op == "not_in" {
				return errors.New("not_in is not supported for certificate names")
			}
			m, err := compileStringMatcher(parser.Object{op: ops[op]})
			if err != nil {
				return err
			}
			checks = append(checks, func(c *x509.Certificate) bool {
				return slices.ContainsFunc(names(c), func(s string) bool { return m(s) })
			})
		}
		return nil
	}
	oneOfStrings := func(get func(*x509.Certificate) string, data parser.Value, canonical func(string) (string, error)) error {
		want, err := parseEach(data, canonical)
		checks = append(checks, func(c *x509.Certificate) bool { return slices.Contains(want, get(c)) })
		return err
	}
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		v := obj[k]
		var err error
		switch k {
		case "fingerprint":
			err = oneOfStrings(fingerprint, v, canonicalFingerprint)
		case "spki_hash":
			err = oneOfStrings(spkiHash, v, canonicalSPKIHash)
		case "san_email":
			err = anySAN(func(c *x509.Certificate) []string { return c.EmailAddresses }, v)
		case "san_dns":
			err = anySAN(func(c *x509.Certificate) []string { return c.DNSNames }, v)
		case "san_uri":
			err = anySAN(uriStrings, v)
		default:
			err = fmt.Errorf("unsupported certificate matcher condition: %s", k)
		}
		if err != nil {
			return nil, err
		}
	}
	matches := every(checks)
	return func(f *Facts) outcome {
		cert := f.certificate()
		return result(cert != nil && matches(cert), criteria.ReasonClientCertificateOK, criteria.ReasonClientCertificateUnauthorized)
	}, nil
}

var (
	longFingerprintRE  = regexp.MustCompile("^[0-9A-F]{2}(:[0-9A-F]{2}){31}$")
	shortFingerprintRE = regexp.MustCompile("^[0-9a-f]{64}$")
)

func canonicalFingerprint(s string) (string, error) {
	switch {
	case shortFingerprintRE.MatchString(s):
		return s, nil
	case longFingerprintRE.MatchString(s):
		return strings.ToLower(strings.ReplaceAll(s, ":", "")), nil
	}
	return "", fmt.Errorf("unsupported certificate fingerprint format (%s)", s)
}

func canonicalSPKIHash(s string) (string, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("certificate SPKI hash must be a base64-encoded SHA-256 hash (was %s)", s)
	}
	return s, nil
}
