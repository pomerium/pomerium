package engine

import (
	"crypto/x509"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/http/httpguts"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/pkg/webauthnutil"
)

// Limits on an expression.
const (
	maxExpressionLength = 16 << 10
	maxNestedLoops      = 2
	maxCost             = 1_000_000
	interruptFrequency  = 100
)

// A variable is a documented field of one of the context roots.
type variable struct {
	typ *types.Type
	doc string
	get func(*Facts) any
}

const (
	typePrefix = "pomerium."
	dataPrefix = "pomerium.data."
)

// vocabulary is the public context. A name that starts with "@" cannot be
// written in an expression; macros use it.
var vocabulary = map[string]map[string]variable{
	"user": {
		"authenticated": {typ: types.BoolType, doc: "true once the user has signed in", get: func(f *Facts) any { return f.identity().userID != "" }},
		"id":            {typ: types.StringType, doc: "identity provider user ID", get: func(f *Facts) any { return f.identity().userID }},
		"email":         {typ: types.StringType, doc: "verified email address; empty if the user has none", get: func(f *Facts) any { email, _, _ := f.knownEmail(); return email }},
		"domain":        {typ: types.StringType, doc: "the part of the email address after the @", get: func(f *Facts) any { email, _, _ := f.knownEmail(); d, _, _ := domainOf(email); return d }},
		"groups":        {typ: types.NewObjectType(typePrefix + "user.groups"), get: func(f *Facts) any { return f }},
		"@claims":       {typ: types.NewMapType(types.StringType, types.DynType), get: func(f *Facts) any { c, _ := f.claims(); return c }},
	},
	"user.groups": {
		"ids":   {typ: types.NewListType(types.StringType), doc: "directory group IDs", get: func(f *Facts) any { ids, _ := f.groupIDs(); return ids }},
		"names": {typ: types.NewListType(types.StringType), doc: "directory group names; anyone who can rename a group can change them", get: func(f *Facts) any { names, _ := f.groupNames(); return names }},
	},
	"device": {
		"registered": {typ: types.BoolType, doc: "true once the device has enrolled", get: func(f *Facts) any { return f.device(webauthnutil.DefaultDeviceType).registered() }},
		"approved":   {typ: types.BoolType, doc: "true once an administrator approved the device", get: func(f *Facts) any { return approved(f) }},
		"id":         {typ: types.StringType, doc: "device credential ID", get: func(f *Facts) any { return f.device(webauthnutil.DefaultDeviceType).credential.GetId() }},
	},
	"http": {
		"method":   {typ: types.StringType, doc: "request method", get: func(f *Facts) any { return f.req.HTTP.Method }},
		"host":     {typ: types.StringType, doc: "requested host without a port", get: func(f *Facts) any { return f.req.HTTP.Hostname }},
		"path":     {typ: types.StringType, doc: "decoded request path without the query", get: func(f *Facts) any { return f.req.HTTP.Path }},
		"@headers": {typ: types.NewMapType(types.StringType, types.StringType), get: func(f *Facts) any { return f.req.HTTP.Headers }},
	},
	"source": {
		"ip": {typ: types.StringType, doc: "client IP address", get: func(f *Facts) any { ip, _ := f.clientIP(); return ip.String() }},
	},
	"cert": {
		"fingerprint": {typ: types.StringType, doc: "SHA-256 of the verified client certificate, lowercase hex", get: fromCert(fingerprint)},
		"spki_hash":   {typ: types.StringType, doc: "SHA-256 of the certificate's public key, base64", get: fromCert(spkiHash)},
		"dns_names":   {typ: types.NewListType(types.StringType), doc: "DNS names", get: fromCert(func(c *x509.Certificate) []string { return c.DNSNames })},
		"emails":      {typ: types.NewListType(types.StringType), doc: "email addresses", get: fromCert(func(c *x509.Certificate) []string { return c.EmailAddresses })},
		"uris":        {typ: types.NewListType(types.StringType), doc: "URIs", get: fromCert(uriStrings)},
	},
	"ssh": {
		"username":        {typ: types.StringType, doc: "requested login name", get: func(f *Facts) any { return f.req.SSH.Username }},
		"public_key":      {typ: types.StringType, doc: "offered key, as in authorized_keys without the comment", get: publicKey},
		"access_approved": {typ: types.BoolType, doc: "true once another person approved this connection", get: func(f *Facts) any { return f.req.SSH.AccessRequestApproved }},
		"@key":            {typ: types.BytesType, get: func(f *Facts) any { return f.req.SSH.PublicKey }},
	},
	"mcp": {
		"method":    {typ: types.StringType, doc: "MCP method, for example tools/call", get: func(f *Facts) any { return f.req.MCP.Method }},
		"tool":      {typ: types.StringType, doc: "tool name in a tools/call", get: func(f *Facts) any { return f.req.MCP.Tool }},
		"arguments": {typ: types.NewMapType(types.StringType, types.DynType), doc: "tool arguments", get: func(f *Facts) any { return f.req.MCP.Arguments }},
	},
}

func approved(f *Facts) bool {
	return f.device(webauthnutil.DefaultDeviceType).enrollment.GetApprovedBy() != ""
}

func publicKey(f *Facts) any {
	key, err := ssh.ParsePublicKey(f.req.SSH.PublicKey)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func fromCert[T any](get func(*x509.Certificate) T) func(*Facts) any {
	return func(f *Facts) any {
		if c := f.certificate(); c != nil && f.req.VerifiedClientCertificate {
			return get(c)
		}
		return *new(T)
	}
}

// typeProvider describes the context to the type checker and reads it at
// request time. Each root is a *Facts, and each data source is a record.
type typeProvider struct {
	types.Provider
	sources map[string]*DataSource
}

func (p *typeProvider) FindStructType(name string) (*types.Type, bool) {
	if strings.HasPrefix(name, typePrefix) {
		return types.NewTypeTypeWithParam(types.NewObjectType(name)), true
	}
	return p.Provider.FindStructType(name)
}

func (p *typeProvider) FindStructFieldType(name, fieldName string) (*types.FieldType, bool) {
	if rest, ok := strings.CutPrefix(name, dataPrefix); ok {
		src, ok := p.sources[rest]
		if !ok || src.Schema[fieldName] == "" {
			return nil, false
		}
		typ := src.Schema[fieldName]
		return &types.FieldType{
			Type:    fieldTypes[typ].typ,
			IsSet:   func(v any) bool { return v.(*typedRecord).fields[fieldName] != nil },
			GetFrom: func(v any) (any, error) { return v.(*typedRecord).get(fieldName, typ) },
		}, true
	}
	if name == typePrefix+"data" {
		src, ok := p.sources[fieldName]
		if !ok {
			return nil, false
		}
		typ := types.NewMapType(types.StringType, types.DynType)
		if len(src.Schema) > 0 {
			typ = types.NewObjectType(dataPrefix + src.Name)
		}
		return &types.FieldType{
			Type:  typ,
			IsSet: func(v any) bool { return v.(*Facts).data(src).status == StatusFound },
			GetFrom: func(v any) (any, error) {
				j := v.(*Facts).data(src)
				if j.status != StatusFound {
					return nil, fmt.Errorf("data.%s has no record for this request", src.Name)
				}
				if len(src.Schema) > 0 {
					return j.typed, nil
				}
				return j.value, nil
			},
		}, true
	}
	if root, ok := strings.CutPrefix(name, typePrefix); ok {
		v, ok := vocabulary[root][fieldName]
		if !ok {
			return nil, false
		}
		return &types.FieldType{
			Type:    v.typ,
			IsSet:   func(x any) bool { return isSet(x.(*Facts).variable(root, fieldName)) },
			GetFrom: func(x any) (any, error) { return x.(*Facts).variable(root, fieldName), nil },
		}, true
	}
	return p.Provider.FindStructFieldType(name, fieldName)
}

// variable reads a variable once per request. The cost limit counts a read as
// one step, so a repeated read must be cheap.
func (f *Facts) variable(root, field string) any {
	name := [2]string{root, field}
	v, ok := f.variables[name]
	if !ok {
		v = vocabulary[root][field].get(f)
		f.variables[name] = v
	}
	return v
}

func isSet(v any) bool {
	switch v := v.(type) {
	case string:
		return v != ""
	case bool:
		return v
	case []string:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	}
	return v != nil
}

// privateHeaders hold credentials and are not available to policy.
var privateHeaders = []string{"Authorization", "Cookie", "Proxy-Authorization", "X-Pomerium-Authorization", "X-Pomerium-Jwt-Assertion", "X-Pomerium-Jwt-Assertion-For"}

func newEnv(sources map[string]*DataSource) (*cel.Env, error) {
	registry, err := types.NewRegistry()
	if err != nil {
		return nil, err
	}
	opts := []cel.EnvOption{
		cel.CustomTypeProvider(&typeProvider{Provider: registry, sources: sources}),
		cel.CustomTypeAdapter(registry),
		cel.CrossTypeNumericComparisons(true),
		cel.ParserExpressionSizeLimit(maxExpressionLength),
		cel.EnableMacroCallTracking(),
		cel.Variable("now", cel.TimestampType),
		cel.Variable("data", cel.ObjectType(typePrefix+"data")),
		cel.ASTValidators(
			cel.ValidateDurationLiterals(),
			cel.ValidateTimestampLiterals(),
			cel.ValidateRegexLiterals(),
			cel.ValidateHomogeneousAggregateLiterals(),
			cel.ValidateComprehensionNestingLimit(maxNestedLoops),
		),
		cel.Macros(
			literalMacro("claim", "user", nil, func(eh cel.MacroExprFactory, target, arg ast.Expr) ast.Expr {
				return eh.NewCall("@claim", eh.NewSelect(target, "@claims"), arg)
			}),
			literalMacro("header", "http", checkHeader, func(eh cel.MacroExprFactory, target, arg ast.Expr) ast.Expr {
				return eh.NewCall("@header", eh.NewSelect(target, "@headers"), arg)
			}),
			literalMacro("inCIDR", "", checkPrefix, func(eh cel.MacroExprFactory, target, arg ast.Expr) ast.Expr {
				return eh.NewCall("@inCIDR", target, arg)
			}),
			literalMacro("signedBy", "ssh", checkAuthority, func(eh cel.MacroExprFactory, target, arg ast.Expr) ast.Expr {
				return eh.NewCall("@signedBy", eh.NewSelect(target, "username"), eh.NewSelect(eh.Copy(target), "@key"), eh.NewIdent("now"), arg)
			}),
		),
		function("@claim", []*types.Type{types.NewMapType(types.StringType, types.DynType), types.StringType}, types.NewListType(types.DynType), func(args []ref.Val) any {
			claims, _ := args[0].Value().(map[string]any)
			v, _ := path(claims, string(args[1].(types.String)))
			list, _ := v.([]any)
			return list
		}),
		function("@header", []*types.Type{types.NewMapType(types.StringType, types.StringType), types.StringType}, types.StringType, func(args []ref.Val) any {
			headers, _ := args[0].Value().(map[string]string)
			return headers[httputil.CanonicalHeaderKey(string(args[1].(types.String)))]
		}),
		function("@inCIDR", []*types.Type{types.StringType, types.StringType}, types.BoolType, func(args []ref.Val) any {
			n, _ := parsePrefix(string(args[1].(types.String))) // the macro checked it
			ip, err := netip.ParseAddr(string(args[0].(types.String)))
			if err != nil {
				return types.WrapErr(err)
			}
			return n.Contains(ip.WithZone("").Unmap().AsSlice())
		}),
		function("@signedBy", []*types.Type{types.StringType, types.BytesType, types.TimestampType, types.StringType}, types.BoolType, func(args []ref.Val) any {
			req := &Request{Now: args[2].Value().(time.Time), SSH: SSH{Username: string(args[0].(types.String)), PublicKey: args[1].(types.Bytes)}}
			ca, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(args[3].(types.String))) //nolint:dogsled // the macro checked it
			return signedBy(req, [][]byte{ca.Marshal()})
		}),
	}
	for root := range vocabulary {
		if strings.Contains(root, ".") {
			continue // a field of another root
		}
		opts = append(opts, cel.Variable(root, cel.ObjectType(typePrefix+root)))
	}
	return cel.NewEnv(opts...)
}

func function(name string, args []*types.Type, out *types.Type, f func([]ref.Val) any) cel.EnvOption {
	return cel.Function(name, cel.Overload(strings.TrimPrefix(name, "@")+"_overload", args, out,
		cel.FunctionBinding(func(args ...ref.Val) ref.Val { return types.DefaultTypeAdapter.NativeToValue(f(args)) })))
}

// literalMacro is a method whose argument must be a string literal, so that it
// is checked when the policy loads and can be found without running it. If root
// is set, it is a method of that part of the context only.
func literalMacro(name, root string, check func(string) error, expand func(eh cel.MacroExprFactory, target, arg ast.Expr) ast.Expr) cel.Macro {
	return cel.ReceiverMacro(name, 1, func(eh cel.MacroExprFactory, target ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
		if root != "" && (target.Kind() != ast.IdentKind || target.AsIdent() != root) {
			return nil, eh.NewError(target.ID(), "write "+root+"."+name+"(...); nothing else has this function")
		}
		lit, ok := literalString(args[0])
		if !ok {
			return nil, eh.NewError(args[0].ID(), name+"() requires a string literal")
		}
		if check != nil {
			if err := check(lit); err != nil {
				return nil, eh.NewError(args[0].ID(), err.Error())
			}
		}
		return expand(eh, target, args[0]), nil
	})
}

func checkHeader(name string) error {
	if !httpguts.ValidHeaderFieldName(name) {
		return fmt.Errorf("%q does not name a header", name)
	}
	if slices.Contains(privateHeaders, httputil.CanonicalHeaderKey(name)) {
		return fmt.Errorf("header %s holds credentials and is not available to policy", name)
	}
	return nil
}

func checkPrefix(s string) error {
	_, err := parsePrefix(s)
	return err
}

func checkAuthority(s string) error {
	_, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s)) //nolint:dogsled
	return err
}
