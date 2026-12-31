// Package engine evaluates authorization policy.
//
// The policy of a route is PPL or CEL. Each language has its own evaluator, and
// both read the same facts and return the same kind of decision. PPL gives the
// answers OPA gave. CEL works in three values: a rule that cannot be checked is
// unknown, which never grants access and never clears a deny rule.
package engine

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

const (
	recordTypeSession        = "type.googleapis.com/session.Session"
	recordTypeServiceAccount = "type.googleapis.com/user.ServiceAccount"
	recordTypeUser           = "type.googleapis.com/user.User"
	recordTypeCredential     = "type.googleapis.com/pomerium.device.Credential"
	recordTypeEnrollment     = "type.googleapis.com/pomerium.device.Enrollment"
)

// Request is everything a policy can learn from the request itself. Its JSON
// form is the document that external data source foreign keys refer to.
type Request struct {
	Now       time.Time
	SessionID string
	HTTP      HTTP
	SSH       SSH
	MCP       MCP
	// ValidClientCertificate is also true if no certificate is required.
	ValidClientCertificate bool
	// VerifiedClientCertificate is true if a trusted CA issued the certificate.
	VerifiedClientCertificate bool
}

// HTTP describes the HTTP request.
type HTTP struct {
	Method            string            `json:"method"`
	Host              string            `json:"host"`
	Hostname          string            `json:"hostname"`
	Path              string            `json:"path"`
	RawPath           string            `json:"raw_path"`
	RawQuery          string            `json:"raw_query"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	ClientCertificate ClientCertificate `json:"client_certificate"`
	IP                string            `json:"ip"`
	Body              string            `json:"body"`
}

// ClientCertificate describes the TLS client certificate.
type ClientCertificate struct {
	Presented     bool   `json:"presented"`
	Leaf          string `json:"leaf,omitempty"`
	Intermediates string `json:"intermediates,omitempty"`
}

// SSH describes an SSH connection.
type SSH struct {
	Username              string
	PublicKey             []byte
	AccessRequestApproved bool
}

// MCP describes an MCP message.
type MCP struct {
	Method    string
	ToolCall  bool
	Tool      string
	Arguments map[string]any
}

// ErrNotFound is returned by a Lookup if there is no record. Any other error means
// that the store could not answer.
var ErrNotFound = errors.New("no record")

// A Lookup reads one record.
type Lookup func(ctx context.Context, recordType, id string) (proto.Message, error)

// A Status is the result of looking for a fact.
type Status uint8

// Statuses.
const (
	StatusUnavailable Status = iota // the store could not answer, or the record is unreadable
	StatusFound
	StatusMissing   // the store answered: there is no such record
	StatusExpired   // there was one, and it is no longer valid
	StatusNeedsUser // the record belongs to a user and nobody is signed in
)

func (s Status) String() string {
	return [...]string{"unavailable", "found", "no record", "expired", "needs sign-in"}[s]
}

type recordKey struct{ typ, id string }

type record struct {
	msg    proto.Message
	status Status
}

// Facts resolves and remembers the facts of one request. Every rule of every
// policy that applies to the request reads the same Facts, so they agree with
// each other. It is not safe for concurrent use.
type Facts struct {
	ctx    context.Context // of the request; an expression reads facts without passing one
	req    *Request
	lookup Lookup

	records   map[recordKey]record
	joined    map[string]joined
	variables map[[2]string]any

	who       *identity
	gotClaims bool
	merged    map[string]any
	gotCert   bool
	cert      *x509.Certificate
	reqDoc    map[string]any
}

// NewFacts creates the facts for a request.
func NewFacts(ctx context.Context, req *Request, lookup Lookup) *Facts {
	return &Facts{
		ctx: ctx, req: req, lookup: lookup,
		records: map[recordKey]record{}, joined: map[string]joined{}, variables: map[[2]string]any{},
	}
}

// Expired reports whether a record is no longer valid.
func Expired(msg proto.Message, now time.Time) bool {
	e, ok := msg.(interface{ GetExpiresAt() *timestamppb.Timestamp })
	return ok && e.GetExpiresAt() != nil && e.GetExpiresAt().AsTime().Before(now)
}

func (f *Facts) record(typ, id string) record {
	if id == "" {
		return record{status: StatusMissing}
	}
	key := recordKey{typ, id}
	if r, ok := f.records[key]; ok {
		return r
	}
	var r record
	switch msg, err := f.lookup(f.ctx, typ, id); {
	case errors.Is(err, ErrNotFound):
		r.status = StatusMissing
	case err != nil:
		r.status = StatusUnavailable
	case Expired(msg, f.req.Now):
		r.status = StatusExpired
	default:
		r = record{msg, StatusFound}
	}
	f.records[key] = r
	return r
}

// identity is the session or service account the request acts as.
type identity struct {
	status  Status // found, missing or unavailable
	msg     proto.Message
	id      string
	userID  string
	session *session.Session // nil for a service account
}

func (f *Facts) identity() *identity {
	if f.who == nil {
		f.who = f.resolveIdentity()
	}
	return f.who
}

func (f *Facts) resolveIdentity() *identity {
	sa := f.record(recordTypeServiceAccount, f.req.SessionID)
	if m, ok := sa.msg.(*user.ServiceAccount); ok {
		return &identity{status: StatusFound, msg: m, id: m.GetId(), userID: m.GetUserId()}
	} else if sa.status == StatusUnavailable || sa.msg != nil {
		return &identity{status: StatusUnavailable}
	}
	r := f.record(recordTypeSession, f.req.SessionID)
	if s, ok := r.msg.(*session.Session); ok && s.GetImpersonateSessionId() != "" {
		r = f.record(recordTypeSession, s.GetImpersonateSessionId())
	}
	if s, ok := r.msg.(*session.Session); ok {
		return &identity{status: StatusFound, msg: s, id: s.GetId(), userID: s.GetUserId(), session: s}
	} else if r.status == StatusUnavailable || r.msg != nil {
		return &identity{status: StatusUnavailable}
	}
	return &identity{status: StatusMissing}
}

func (f *Facts) signedIn() bool { return f.identity().id != "" }

func (f *Facts) user() (*user.User, Status) {
	if s := f.identity().status; s == StatusUnavailable {
		return nil, s
	}
	r := f.record(recordTypeUser, f.identity().userID)
	u, ok := r.msg.(*user.User)
	if r.status == StatusFound && !ok {
		return nil, StatusUnavailable
	}
	return u, r.status
}

func (f *Facts) directoryUser() (*structpb.Struct, Status) {
	if s := f.identity().status; s == StatusUnavailable {
		return nil, s
	}
	r := f.record(directory.UserRecordType, f.identity().userID)
	u, ok := r.msg.(*structpb.Struct)
	if r.status == StatusFound && !ok {
		return nil, StatusUnavailable
	}
	return u, r.status
}

// groupIDs returns the directory groups of the user.
func (f *Facts) groupIDs() ([]string, Status) {
	du, status := f.directoryUser()
	field := du.GetFields()["group_ids"]
	if status != StatusFound || field.AsInterface() == nil {
		return []string{}, status
	}
	_, ok := field.GetKind().(*structpb.Value_ListValue)
	ids := make([]string, 0, len(field.GetListValue().GetValues()))
	for _, v := range field.GetListValue().GetValues() {
		_, isString := v.GetKind().(*structpb.Value_StringValue)
		ok = ok && isString
		ids = append(ids, v.GetStringValue())
	}
	if !ok {
		return []string{}, StatusUnavailable
	}
	return ids, StatusFound
}

// groupNames returns the names of all groups of the user, or no names: with some
// of them missing, a deny rule could not tell that it does not match.
func (f *Facts) groupNames() ([]string, Status) {
	ids, status := f.groupIDs()
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		r := f.record(directory.GroupRecordType, id)
		group, _ := r.msg.(*structpb.Struct)
		field := group.GetFields()["name"].AsInterface()
		name, isString := field.(string)
		if r.status == StatusUnavailable || r.msg != nil && group == nil || field != nil && !isString {
			return []string{}, StatusUnavailable
		} else if name == "" {
			status = StatusMissing
		}
		names = append(names, name)
	}
	if status != StatusFound {
		return []string{}, status
	}
	return names, StatusFound
}

// email is the directory email, or the email the identity provider asserted if
// it did not say the email is unverified. It is a JSON value because the
// directory record is a free-form document.
func (f *Facts) email() (any, Status) {
	du, status := f.directoryUser()
	if status == StatusUnavailable {
		return nil, status
	}
	if v, ok := du.GetFields()["email"]; ok && v.AsInterface() != "" {
		return v.AsInterface(), StatusFound
	}
	return f.userEmail()
}

func (f *Facts) userEmail() (any, Status) {
	u, status := f.user()
	if status == StatusUnavailable {
		return nil, status
	}
	if emailVerified(f.identity().session.GetClaims()) && emailVerified(u.GetClaims()) {
		return u.GetEmail(), StatusFound
	}
	return "", StatusFound
}

// clientIP is the address in the one form that CEL compares and data sources use.
func (f *Facts) clientIP() (netip.Addr, error) {
	ip, err := netip.ParseAddr(f.req.HTTP.IP)
	return ip.WithZone("").Unmap(), err
}

const noUserRecord = "there is no record of this user"

// knownEmail is the email for CEL. Unlike email, it says when the address is not
// known, because an empty address would satisfy user.email != "a@example.com".
func (f *Facts) knownEmail() (email string, status Status, why string) {
	v, status := f.email()
	if v == nil && status == StatusFound {
		v, status = f.userEmail() // the directory has the user, and no email
	}
	email, isString := v.(string)
	if status == StatusUnavailable || !isString {
		return "", StatusUnavailable, "the user record could not be read"
	} else if email != "" {
		return email, StatusFound, ""
	}
	switch u, found := f.user(); {
	case found == StatusUnavailable:
		return "", found, "the user record could not be read"
	case found != StatusFound:
		return "", StatusMissing, noUserRecord
	case u.GetEmail() != "":
		return "", StatusMissing, "the identity provider has not verified the email address"
	}
	return "", StatusFound, ""
}

func emailVerified(claims map[string]*structpb.ListValue) bool {
	list, ok := claims["email_verified"]
	if !ok {
		return true
	}
	for _, v := range list.GetValues() {
		if v.GetBoolValue() || v.GetStringValue() == "true" {
			return true
		}
	}
	return false
}

var emailRE = regexp.MustCompile(`^("([^"\\]|\\.)*"|[^@"\s()<>]+)@[^@"\s()<>]+$`)

// domainOf returns the domain of an email address, or false if v is not one.
//
// Products have compiled the PPL domain criterion with two address parsers: a
// pattern, and the one in net/mail. They disagree about addresses such as
// "a@example.com (note)" and "a..b@example.com". The domain is unavailable for
// those, so that neither an allow nor a deny rule depends on which product
// compiled the policy.
func domainOf(v any) (string, bool, Status) {
	s, _ := v.(string)
	var byPattern, byParser string
	if emailRE.MatchString(s) {
		byPattern = s[strings.LastIndexByte(s, '@')+1:]
	}
	if addr, err := mail.ParseAddress(s); err == nil && !strings.Contains(s, "<") {
		byParser = addr.Address[strings.LastIndexByte(addr.Address, '@')+1:]
	}
	if byPattern != byParser {
		return "", false, StatusUnavailable
	}
	return byPattern, byPattern != "", StatusFound
}

// claims merges session and user claims. User claims win.
func (f *Facts) claims() (map[string]any, Status) {
	u, status := f.user()
	if status == StatusUnavailable {
		return nil, status
	}
	if !f.gotClaims {
		f.gotClaims = true
		f.merged = map[string]any{}
		for _, claims := range []map[string]*structpb.ListValue{f.identity().session.GetClaims(), u.GetClaims()} {
			for k, v := range claims {
				f.merged[k] = v.AsSlice()
			}
		}
	}
	return f.merged, StatusFound
}

// path reads a nested value. A literal key wins over a path, and a path has two
// to five segments separated by "/" or ".".
func path(obj map[string]any, key string) (any, bool) {
	if v, ok := obj[key]; ok {
		return v, true
	}
	segments := strings.Split(strings.ReplaceAll(key, ".", "/"), "/")
	if len(segments) < 2 || len(segments) > 5 {
		return nil, false
	}
	var v any = obj
	for _, s := range segments {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[s]; !ok {
			return nil, false
		}
	}
	return v, true
}

type deviceFacts struct {
	credential *device.Credential
	enrollment *device.Enrollment
	status     Status
}

func (d deviceFacts) registered() bool {
	return d.credential.GetId() != "" && d.enrollment.GetId() != ""
}

func (f *Facts) device(typ string) deviceFacts {
	who := f.identity()
	if who.status == StatusUnavailable {
		return deviceFacts{status: StatusUnavailable}
	}
	for _, d := range who.session.GetDeviceCredentials() {
		if _, ok := d.GetCredential().(*session.Session_DeviceCredential_Id); !ok || d.GetTypeId() != typ {
			continue
		}
		out := deviceFacts{status: StatusFound}
		r := f.record(recordTypeCredential, d.GetId())
		out.credential, _ = r.msg.(*device.Credential)
		if r.status == StatusUnavailable || r.msg != nil && out.credential == nil {
			return deviceFacts{status: StatusUnavailable}
		}
		r = f.record(recordTypeEnrollment, out.credential.GetEnrollmentId())
		out.enrollment, _ = r.msg.(*device.Enrollment)
		if r.status == StatusUnavailable || r.msg != nil && out.enrollment == nil {
			return deviceFacts{status: StatusUnavailable}
		}
		return out
	}
	return deviceFacts{status: StatusMissing}
}

func (f *Facts) certificate() *x509.Certificate {
	if !f.gotCert {
		f.gotCert = true
		if leaf := f.req.HTTP.ClientCertificate.Leaf; leaf != "" {
			f.cert, _ = cryptutil.ParsePEMCertificate([]byte(leaf))
		}
	}
	return f.cert
}

func (f *Facts) requestDocument() map[string]any {
	if f.reqDoc == nil {
		f.reqDoc = document(f.req.HTTP)
		if doc, ok := f.reqDoc["client_certificate"].(map[string]any); ok && f.certificate() != nil {
			doc["fingerprint"] = fingerprint(f.certificate())
		}
	}
	return f.reqDoc
}

// document returns nil if v has no JSON form.
func document(v any) map[string]any {
	doc := map[string]any{}
	if bs, err := json.Marshal(v); err != nil || json.Unmarshal(bs, &doc) != nil {
		return nil
	}
	return doc
}
