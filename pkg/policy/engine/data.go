package engine

import (
	"crypto/sha1" //nolint:gosec // FleetDM identifies certificates by SHA-1
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"cel.dev/cel-go/common/types"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
)

// fieldTypes are the types that a schema can declare. read converts a value as
// encoding/json decodes it.
var fieldTypes = map[string]struct {
	typ  *types.Type
	read func(any) (any, bool)
}{
	"any":     {types.DynType, as[any]},
	"bool":    {types.BoolType, as[bool]},
	"int":     {types.IntType, integer},
	"ints":    {types.NewListType(types.IntType), listOf[int64](integer)},
	"double":  {types.DoubleType, as[float64]},
	"string":  {types.StringType, as[string]},
	"strings": {types.NewListType(types.StringType), listOf[string](as[string])},
	"timestamp": {types.TimestampType, func(v any) (any, bool) {
		s, _ := v.(string)
		t, err := time.Parse(time.RFC3339, s)
		return t, err == nil
	}},
}

// A DataSource contributes the variable data.<Name> to CEL. It cannot add
// syntax or functions, and an expression cannot choose which record is read.
type DataSource struct {
	Name string
	// Schema is optional. With a schema, a misspelled field is a configuration
	// error instead of a failure at request time.
	Schema map[string]string
	// Resolve finds the record for a request.
	Resolve Resolver
}

// A Resolver finds the record of a data source.
type Resolver func(f *Facts) (map[string]any, Status, cause)

// A cause explains why the value of a foreign key is not known, when nothing is
// wrong with the source itself.
type cause struct {
	reason criteria.Reason
	note   string
}

var (
	dataSourceNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	fieldNameRE      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// CEL cannot select a field with one of these names
	celKeywords = []string{"false", "in", "null", "true"}
)

// ForeignKey resolves the record of the given type whose id is the value of a
// field of the request, session or user, for example "user.id".
func ForeignKey(recordType, foreignKey string) Resolver {
	return func(f *Facts) (map[string]any, Status, cause) {
		id, status, why := f.sourceKey(foreignKey)
		if status != StatusFound {
			return nil, status, why
		}
		fields, status := f.object(recordType, id)
		return fields, status, cause{}
	}
}

func (f *Facts) object(recordType, id string) (map[string]any, Status) {
	r := f.record(recordType, id)
	s, ok := r.msg.(*structpb.Struct)
	if r.status == StatusFound && !ok {
		return nil, StatusUnavailable
	} else if r.status != StatusFound {
		return nil, r.status
	}
	return s.AsMap(), StatusFound
}

// sourceKey is foreignKey for a named data source. It reports a value that is
// not known, where the PPL record criterion sees a missing one, and it ignores a
// certificate that nobody verified.
func (f *Facts) sourceKey(key string) (string, Status, cause) {
	if name, ok := headerKey(key); ok {
		v := f.req.HTTP.Headers[httputil.CanonicalHeaderKey(name)]
		return v, foundIf(v != ""), cause{}
	}
	key = strings.ReplaceAll(key, ".", "/")
	fact := map[string]string{"request/ip": "source.ip", "user/id": "user.id", "session/user_id": "user.id", "user/email": "user.email"}[key]
	if fact == "" && strings.HasPrefix(key, "user/") {
		fact = "user.@claims" // another field of the same record
	}
	if g, known := f.gap(fact); !known && g.reason == criteria.ReasonUserUnauthenticated {
		return "", StatusNeedsUser, cause{}
	} else if !known {
		return "", StatusUnavailable, cause{g.reason, g.note}
	}
	switch {
	case fact == "source.ip":
		ip, _ := f.clientIP()
		return ip.String(), StatusFound, cause{}
	case fact == "user.email":
		email, _, _ := f.knownEmail()
		return email, foundIf(email != ""), cause{}
	case strings.HasPrefix(key, "request/client_certificate/") && !f.req.VerifiedClientCertificate:
		return "", StatusMissing, cause{}
	}
	id, status := f.foreignKey(key)
	return id, status, cause{criteria.ReasonDataUnavailable, "foreign key " + key + " could not be read"}
}

// headerKey returns the header that a foreign key such as
// "request.headers.X-Tenant" names.
func headerKey(key string) (string, bool) {
	if name, ok := strings.CutPrefix(key, "request.headers."); ok {
		return name, true
	}
	return strings.CutPrefix(key, "request/headers/")
}

// ForeignKey returns the record ID that a data source with this key looks for.
func (f *Facts) ForeignKey(key string) (id string, ok bool) {
	id, status, _ := f.sourceKey(key)
	return id, status == StatusFound
}

func (f *Facts) foreignKey(key string) (string, Status) {
	root, rest, _ := strings.Cut(strings.ReplaceAll(key, ".", "/"), "/")
	var doc map[string]any
	switch root {
	case "request":
		if rest == "ip" {
			return f.req.HTTP.IP, foundIf(f.req.HTTP.IP != "")
		}
		doc = f.requestDocument()
	case "session", "user":
		who := f.identity()
		if who.status == StatusUnavailable {
			return "", StatusUnavailable
		}
		if !f.signedIn() {
			return "", StatusNeedsUser
		}
		if root == "session" {
			doc = document(who.msg)
			break
		}
		if rest == "id" {
			// the session names the user even if there is no user record
			return who.userID, foundIf(who.userID != "")
		}
		u, status := f.user()
		if status != StatusFound {
			return "", status
		}
		doc = document(u)
	default:
		return "", StatusMissing
	}
	if doc == nil {
		return "", StatusUnavailable
	}
	v, ok := path(doc, rest)
	id, isString := v.(string)
	if ok && !isString {
		return "", StatusUnavailable
	}
	return id, foundIf(id != "")
}

// CheckForeignKey reports an error unless key names a text field of the request,
// the session or the user. A misspelled key would look like a missing record.
func CheckForeignKey(key string) error {
	root, field, _ := strings.Cut(strings.ReplaceAll(key, ".", "/"), "/")
	var messages []proto.Message
	switch root {
	case "request":
		if header, ok := headerKey(key); ok {
			return checkHeader(header)
		} else if slices.Contains(requestKeys, field) {
			return nil
		}
	case "session":
		messages = []proto.Message{new(session.Session), new(user.ServiceAccount)}
	case "user":
		messages = []proto.Message{new(user.User)}
	default:
		return fmt.Errorf("foreign key %q must start with request, session or user", key)
	}
	for _, m := range messages {
		fd := m.ProtoReflect().Descriptor().Fields().ByName(protoreflect.Name(field))
		if fd != nil && fd.Kind() == protoreflect.StringKind && fd.Cardinality() != protoreflect.Repeated {
			return nil
		}
	}
	return fmt.Errorf("foreign key %q does not name a text field", key)
}

var requestKeys = []string{
	"ip", "method", "host", "hostname", "path", "raw_path", "raw_query", "url", "body",
	"client_certificate/fingerprint", "client_certificate/leaf", "client_certificate/intermediates",
}

func foundIf(ok bool) Status {
	if ok {
		return StatusFound
	}
	return StatusMissing
}

const (
	recordTypeFleetCertificate = "fleetdm.com/CertificateSHA1Fingerprint"
	recordTypeFleetHost        = "fleetdm.com/Host"
)

// FleetDM resolves the FleetDM host that holds the verified client certificate.
var FleetDM Resolver = func(f *Facts) (map[string]any, Status, cause) {
	if !f.req.VerifiedClientCertificate {
		return nil, StatusMissing, cause{}
	}
	host, status := f.fleetHost()
	return host, status, cause{}
}

func (f *Facts) fleetHost() (map[string]any, Status) {
	cert := f.certificate()
	if cert == nil || !f.req.HTTP.ClientCertificate.Presented {
		return nil, StatusMissing
	}
	sum := sha1.Sum(cert.Raw) //nolint:gosec
	mapping, status := f.object(recordTypeFleetCertificate, hex.EncodeToString(sum[:]))
	if status != StatusFound {
		return nil, status
	}
	id, _ := mapping["host_id"].(string)
	if id == "" {
		return nil, StatusUnavailable
	}
	return f.object(recordTypeFleetHost, id)
}

// joined is a resolved data source.
type joined struct {
	value  map[string]any
	typed  *typedRecord
	status Status
	why    cause
}

// SetData gives a data source a record without looking for one, to try a policy
// on a sample request. The fields are JSON values as encoding/json decodes them,
// so a number is a float64. A nil map means that there is no record.
func (f *Facts) SetData(name string, fields map[string]any) {
	f.joined[name] = joined{value: fields, typed: &typedRecord{fields, map[string]any{}}, status: foundIf(fields != nil)}
}

func (f *Facts) data(src *DataSource) joined {
	if j, ok := f.joined[src.Name]; ok {
		return j
	}
	fields, status, why := src.Resolve(f)
	j := joined{fields, &typedRecord{fields, map[string]any{}}, status, why}
	f.joined[src.Name] = j
	return j
}

// typedRecord is the record of a source that has a schema.
type typedRecord struct {
	fields map[string]any
	read   map[string]any
}

// String keeps the record out of error messages, which are logged.
func (r *typedRecord) String() string { return "a record" }

// get reads a field as its declared type.
func (r *typedRecord) get(name, typ string) (any, error) {
	if v, ok := r.read[name]; ok {
		return v, nil
	}
	if r.fields[name] == nil {
		return nil, fmt.Errorf("the record has no field %q", name)
	}
	v, ok := fieldTypes[typ].read(r.fields[name])
	if !ok {
		return nil, fmt.Errorf("field %q is not a %s", name, typ)
	}
	r.read[name] = v
	return v, nil
}

func as[T any](v any) (any, bool) {
	x, ok := v.(T)
	return x, ok
}

func integer(v any) (any, bool) {
	n, ok := v.(float64)
	return int64(n), ok && n == math.Trunc(n) && n >= math.MinInt64 && n < math.MaxInt64
}

func listOf[T any](read func(any) (any, bool)) func(any) (any, bool) {
	return func(v any) (any, bool) {
		list, ok := v.([]any)
		out := make([]T, len(list))
		for i, x := range list {
			value, valid := read(x)
			out[i], _ = value.(T)
			ok = ok && valid
		}
		return out, ok
	}
}
