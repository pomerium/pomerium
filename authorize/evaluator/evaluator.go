// Package evaluator contains rego evaluators for evaluating authorize policy.
package evaluator

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/go-set/v3"
	"github.com/open-policy-agent/opa/rego"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/authorize/checkrequest"
	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/errgrouputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/telemetry/metrics"
	"github.com/pomerium/pomerium/pkg/contextutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/logfields"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

// Request contains the inputs needed for evaluation.
type Request struct {
	IsInternal         bool
	IsConsole          bool
	Policy             *config.Policy
	HTTP               RequestHTTP
	SSH                RequestSSH
	MCP                RequestMCP
	Session            RequestSession
	BearerTokenFormat  configpb.BearerTokenFormat
	EnvoyRouteChecksum uint64
	EnvoyRouteID       string

	session proto.Message
}

// A SessionRecord is a session or a service account.
type SessionRecord interface {
	proto.Message
	GetId() string
	GetUserId() string
}

// SetSession sets the session or service account that the request acts as.
// Evaluation uses the record as it is, because reading it again could miss a
// session that was just written.
func (r *Request) SetSession(s SessionRecord) {
	r.Session = RequestSession{ID: s.GetId(), UserID: s.GetUserId()}
	r.session = s
}

// RequestHTTP is the HTTP field in the request.
type RequestHTTP = engine.HTTP

// RequestHTTPFromCheckRequest populates a RequestHTTP from an Envoy CheckRequest proto.
func RequestHTTPFromCheckRequest(
	ctx context.Context,
	in *envoy_service_auth_v3.CheckRequest,
) RequestHTTP {
	requestURL := checkrequest.GetURL(in)
	rawPath, rawQuery, _ := strings.Cut(in.GetAttributes().GetRequest().GetHttp().GetPath(), "?")
	attrs := in.GetAttributes()
	clientCertMetadata := attrs.GetMetadataContext().GetFilterMetadata()["com.pomerium.client-certificate-info"]
	return RequestHTTP{
		Method:            attrs.GetRequest().GetHttp().GetMethod(),
		Host:              attrs.GetRequest().GetHttp().GetHost(),
		Hostname:          requestURL.Hostname(),
		Path:              requestURL.Path,
		RawPath:           rawPath,
		RawQuery:          rawQuery,
		URL:               requestURL.String(),
		Headers:           checkrequest.GetHeaders(in),
		ClientCertificate: getClientCertificateInfo(ctx, clientCertMetadata),
		IP:                attrs.GetSource().GetAddress().GetSocketAddress().GetAddress(),
		Body:              attrs.GetRequest().GetHttp().GetBody(),
	}
}

// ClientCertificateInfo contains information about the certificate presented
// by the client (if any).
type ClientCertificateInfo = engine.ClientCertificate

// getClientCertificateInfo translates from the client certificate Envoy
// metadata to the ClientCertificateInfo type.
func getClientCertificateInfo(
	ctx context.Context, metadata *structpb.Struct,
) ClientCertificateInfo {
	var c ClientCertificateInfo
	if metadata == nil {
		return c
	}
	c.Presented = metadata.Fields["presented"].GetBoolValue()
	escapedChain := metadata.Fields["chain"].GetStringValue()
	if escapedChain == "" {
		// No validated client certificate.
		return c
	}

	chain, err := url.QueryUnescape(escapedChain)
	if err != nil {
		log.Ctx(ctx).Error().Str("chain", escapedChain).Err(err).
			Msg(`received unexpected client certificate "chain" value`)
		return c
	}

	// Split the chain into the leaf and any intermediate certificates.
	p, rest := pem.Decode([]byte(chain))
	if p == nil {
		log.Ctx(ctx).Error().Str("chain", escapedChain).
			Msg(`received unexpected client certificate "chain" value (no PEM block found)`)
		return c
	}
	c.Leaf = string(pem.EncodeToMemory(p))
	c.Intermediates = string(rest)
	return c
}

type SSHEvalMode int

const (
	EvalModeDefault SSHEvalMode = iota
	EvalModeReverseTunnel
)

type RequestSSH struct {
	Username              string `json:"username"`
	PublicKey             []byte `json:"publickey"`
	AccessRequestApproved bool   `json:"access_request_approved"`

	EvalMode SSHEvalMode `json:"-"`
}

// RequestSession is the session field in the request.
type RequestSession struct {
	ID     string `json:"id"`
	UserID string `json:"user_id"`
}

// Result is the result of evaluation.
type Result struct {
	Allow               RuleResult
	Deny                RuleResult
	Headers             http.Header
	HeadersToRemove     []string
	DynamicMetadata     map[string]*structpb.Value
	Traces              []contextutil.PolicyEvaluationTrace
	AdditionalLogFields map[logfields.AuthorizeLogField]any
	PolicyErrors        []string
}

func (r *Result) HasReason(reason criteria.Reason) bool {
	return r.Allow.Reasons.Has(reason) || r.Deny.Reasons.Has(reason)
}

// Answer returns what the client gets.
func (r *Result) Answer() engine.Answer { return answer(r.Allow, r.Deny) }

// An Evaluator evaluates policies.
type Evaluator struct {
	evaluationCount, allowCount, denyCount metric.Int64Counter
	evaluationDuration                     metric.Int64Histogram

	store                 *store.Store
	policyEvaluators      map[string]*PolicyEvaluator
	headersEvaluators     *HeadersEvaluator
	clientCA              []byte
	clientCRL             []byte
	clientCertConstraints ClientCertConstraints

	cfgCacheKey uint64
}

// New creates a new Evaluator.
func New(
	ctx context.Context, store *store.Store, previous *Evaluator, options ...Option,
) (*Evaluator, error) {
	cfg := getConfig(options...)

	e := &Evaluator{
		evaluationCount: metrics.Int64Counter("authorize.evaluator.evaluations",
			metric.WithDescription("Number of evaluations."),
			metric.WithUnit("{evaluation}")),
		allowCount: metrics.Int64Counter("authorize.evaluator.allowals",
			metric.WithDescription("Number of allowals."),
			metric.WithUnit("{allowal}")),
		denyCount: metrics.Int64Counter("authorize.evaluator.denials",
			metric.WithDescription("Number of denials."),
			metric.WithUnit("{denial}")),
		evaluationDuration: metrics.Int64Histogram("authorize.evaluator.evaluation.duration",
			metric.WithDescription("Duration of evaluation."),
			metric.WithUnit("ms")),

		store:                 store,
		clientCA:              cfg.ClientCA,
		clientCRL:             cfg.ClientCRL,
		clientCertConstraints: cfg.ClientCertConstraints,
		cfgCacheKey:           cfg.cacheKey(),
	}

	// If there is a previous Evaluator constructed from the same settings, we
	// can reuse the HeadersEvaluator along with any PolicyEvaluators for
	// unchanged policies.
	var cachedPolicyEvaluators map[string]*PolicyEvaluator
	if previous != nil && previous.cfgCacheKey == e.cfgCacheKey {
		e.headersEvaluators = previous.headersEvaluators
		cachedPolicyEvaluators = previous.policyEvaluators
	} else {
		e.headersEvaluators = NewHeadersEvaluator(store)
	}
	create, err := NewPolicyEvaluatorFactory(cfg.DataSources, cfg.AddDefaultClientCertificateRule)
	if err != nil {
		return nil, fmt.Errorf("authorize: %w", err)
	}
	if cfg.CompareWithOPA {
		create = compareWithOPA(ctx, create, cfg.AddDefaultClientCertificateRule)
	}
	e.policyEvaluators, err = getOrCreatePolicyEvaluators(ctx, cfg, store, create, cachedPolicyEvaluators)
	if err != nil {
		return nil, err
	}
	if err := updateStore(ctx, store, cfg); err != nil {
		return nil, err
	}

	return e, nil
}

type routeEvaluator struct {
	id        string
	evaluator *PolicyEvaluator
}

func getOrCreatePolicyEvaluators(
	ctx context.Context, cfg *evaluatorConfig, store *store.Store,
	create func(*store.Store, *config.Policy) (*PolicyEvaluator, error),
	cachedPolicyEvaluators map[string]*PolicyEvaluator,
) (map[string]*PolicyEvaluator, error) {
	now := time.Now()

	var reusedCount int
	m := make(map[string]*PolicyEvaluator)
	var builders []errgrouputil.BuilderFunc[routeEvaluator]
	for i := range cfg.Policies {
		configPolicy := cfg.Policies[i]
		id, err := configPolicy.RouteID()
		if err != nil {
			return nil, fmt.Errorf("authorize: error computing policy route id: %w", err)
		}
		p := cachedPolicyEvaluators[id]
		if p != nil && p.policyChecksum == configPolicy.PolicyChecksum() {
			m[id] = p
			reusedCount++
			continue
		}
		builders = append(builders, func(context.Context) (*routeEvaluator, error) {
			evaluator, err := create(store, configPolicy)
			if err != nil {
				return nil, fmt.Errorf("authorize: error building evaluator for route %s: %w", configPolicy.From, err)
			}
			evaluator.explain = cfg.Explain
			return &routeEvaluator{
				id:        id,
				evaluator: evaluator,
			}, nil
		})
	}

	evals, errs := errgrouputil.Build(ctx, builders...)
	if len(errs) > 0 {
		for _, err := range errs {
			log.Ctx(ctx).Error().Msg(err.Error())
		}
		return nil, fmt.Errorf("authorize: error building policy evaluators: %w", errors.Join(errs...))
	}

	for _, p := range evals {
		m[p.id] = p.evaluator
	}

	log.Ctx(ctx).Debug().
		Dur("duration", time.Since(now)).
		Int("reused-policies", reusedCount).
		Int("created-policies", len(cfg.Policies)-reusedCount).
		Msg("updated policy evaluators")
	return m, nil
}

// Evaluate evaluates the policy and, if it allows the request, generates the
// identity headers.
func (e *Evaluator) Evaluate(ctx context.Context, req *Request) (*Result, error) {
	ctx, span := trace.Continue(ctx, "authorize.Evaluator.Evaluate")
	defer span.End()

	start := time.Now()

	// The headers describe the identity that the policy was evaluated for, so
	// both read each record once and use the same time.
	lookup := lookupOnce(e.store.LookupDataBrokerRecord, req.session)

	var policyOutput *PolicyResponse
	var err error
	if req.IsInternal {
		policyOutput, err = e.evaluateInternal(ctx, req)
	} else {
		policyOutput, err = e.evaluatePolicy(ctx, req, start, lookup)
	}
	if err != nil {
		return nil, err
	}

	// The headers hold credentials. Only a request that is allowed needs them.
	headersOutput := new(HeadersResponse)
	if answer(policyOutput.Allow, policyOutput.Deny) == engine.AnswerGrant {
		headersOutput, err = e.headersEvaluators.evaluate(ctx, req, start, lookup)
		if err != nil {
			return nil, err
		}
	}

	e.evaluationCount.Add(ctx, 1)
	if policyOutput.Deny.Value {
		e.denyCount.Add(ctx, 1)
	} else if policyOutput.Allow.Value {
		e.allowCount.Add(ctx, 1)
	}
	e.evaluationDuration.Record(ctx, time.Since(start).Milliseconds())

	res := &Result{
		Allow:               policyOutput.Allow,
		Deny:                policyOutput.Deny,
		Headers:             headersOutput.Headers,
		HeadersToRemove:     headersOutput.HeadersToRemove,
		DynamicMetadata:     headersOutput.DynamicMetadata,
		Traces:              policyOutput.Traces,
		AdditionalLogFields: headersOutput.AdditionalLogFields,
		PolicyErrors:        policyOutput.Errors,
	}
	if policyOutput.Explanation != "" {
		if res.AdditionalLogFields == nil {
			res.AdditionalLogFields = map[logfields.AuthorizeLogField]any{}
		}
		res.AdditionalLogFields[logfields.AuthorizeLogFieldPolicyExplanation] = policyOutput.Explanation
	}
	return res, nil
}

// lookupOnce remembers every record and every failure, for one request. It
// starts with the session or service account that the request acts as, if any.
func lookupOnce(lookup engine.Lookup, identity proto.Message) engine.Lookup {
	type key struct{ recordType, id string }
	type result struct {
		msg proto.Message
		err error
	}
	seen := map[key]result{}
	switch m := identity.(type) {
	case *session.Session:
		seen[key{grpcutil.GetTypeURL(m), m.GetId()}] = result{msg: m}
		seen[key{grpcutil.GetTypeURL(new(user.ServiceAccount)), m.GetId()}] = result{err: engine.ErrNotFound}
	case *user.ServiceAccount:
		seen[key{grpcutil.GetTypeURL(m), m.GetId()}] = result{msg: m}
	}
	return func(ctx context.Context, recordType, id string) (proto.Message, error) {
		k := key{recordType, id}
		r, ok := seen[k]
		if !ok {
			r.msg, r.err = lookup(ctx, recordType, id)
			seen[k] = r
		}
		return r.msg, r.err
	}
}

// Internal endpoints that require a logged-in user.
var internalPathsNeedingLogin = set.From([]string{
	endpoints.PathPomeriumJWT,
	endpoints.PathPomeriumUser,
	endpoints.PathPomeriumWebAuthn,
	endpoints.PathPomeriumRoutes,
	endpoints.PathPomeriumAPIRoutes,
	endpoints.PathPomeriumMCPAuthorize,
	endpoints.PathPomeriumMCPClientCallback,
	endpoints.PathPomeriumMCPConnect,
	endpoints.PathPomeriumMCPRoutes,
})

func (e *Evaluator) evaluateInternal(_ context.Context, req *Request) (*PolicyResponse, error) {
	if internalPathsNeedingLogin.Contains(req.HTTP.Path) {
		if req.Session.ID == "" {
			return &PolicyResponse{
				Allow: NewRuleResult(false, criteria.ReasonUserUnauthenticated),
			}, nil
		}
	}

	return &PolicyResponse{
		Allow: NewRuleResult(true, criteria.ReasonPomeriumRoute),
	}, nil
}

func (e *Evaluator) evaluatePolicy(ctx context.Context, req *Request, now time.Time, lookup engine.Lookup) (*PolicyResponse, error) {
	if req.Policy == nil {
		return &PolicyResponse{
			Deny: NewRuleResult(true, criteria.ReasonRouteNotFound),
		}, nil
	}

	id, err := req.Policy.RouteID()
	if err != nil {
		return nil, fmt.Errorf("authorize: error computing policy route id: %w", err)
	}

	policyEvaluator, ok := e.policyEvaluators[id]
	if !ok {
		return &PolicyResponse{
			Deny: NewRuleResult(true, criteria.ReasonRouteNotFound),
		}, nil
	}

	clientCA, err := e.getClientCA(req.Policy)
	if err != nil {
		return nil, err
	}

	isValidClientCertificate, err := isValidClientCertificate(
		clientCA, string(e.clientCRL), req.HTTP.ClientCertificate, e.clientCertConstraints)
	if err != nil {
		return nil, fmt.Errorf("authorize: error validating client certificate: %w", err)
	}

	return policyEvaluator.EvaluateAt(ctx, &PolicyRequest{
		HTTP:                     req.HTTP,
		SSH:                      req.SSH,
		MCP:                      req.MCP,
		Session:                  req.Session,
		IsValidClientCertificate: isValidClientCertificate,

		ClientCertificateVerified: isValidClientCertificate && clientCA != "",
		lookup:                    lookup,
	}, now)
}

func (e *Evaluator) getClientCA(policy *config.Policy) (string, error) {
	if policy != nil && policy.TLSDownstreamClientCA != "" {
		bs, err := base64.StdEncoding.DecodeString(policy.TLSDownstreamClientCA)
		if err != nil {
			return "", err
		}
		return string(bs), nil
	}

	return string(e.clientCA), nil
}

func updateStore(ctx context.Context, store *store.Store, cfg *evaluatorConfig) error {
	jwk, err := getJWK(cfg)
	if err != nil {
		return fmt.Errorf("authorize: couldn't create signer: %w", err)
	}
	jwtAssertionKeys := getJWTAssertionKeys(ctx, cfg)

	store.UpdateGoogleCloudServerlessAuthenticationServiceAccount(
		cfg.GoogleCloudServerlessAuthenticationServiceAccount,
	)
	store.UpdateJWTClaimHeaders(cfg.JWTClaimsHeaders)
	store.UpdateJWTGroupsFilter(cfg.JWTGroupsFilter)
	store.UpdateDefaultJWTIssuerFormat(cfg.DefaultJWTIssuerFormat)
	if cfg.CompareWithOPA { // only custom Rego can read them
		store.UpdateRoutePolicies(cfg.Policies)
	}
	store.UpdateSigningKey(jwk)
	store.UpdateJWTAssertionKeys(jwtAssertionKeys)
	store.UpdateMCPAccessTokenProvider(cfg.MCPAccessTokenProvider)

	return nil
}

func getJWK(cfg *evaluatorConfig) (*jose.JSONWebKey, error) {
	var decodedCert []byte
	// if we don't have a signing key, generate one
	if len(cfg.SigningKey) == 0 {
		key, err := cryptutil.NewSigningKey()
		if err != nil {
			return nil, fmt.Errorf("couldn't generate signing key: %w", err)
		}
		decodedCert, err = cryptutil.EncodePrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("bad signing key: %w", err)
		}
	} else {
		decodedCert = cfg.SigningKey
	}

	jwk, err := cryptutil.PrivateJWKFromBytes(decodedCert)
	if err != nil {
		return nil, fmt.Errorf("couldn't generate signing key: %w", err)
	}

	return jwk, nil
}

func safeEval(ctx context.Context, q rego.PreparedEvalQuery, options ...rego.EvalOption) (resultSet rego.ResultSet, err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("%v", e)
		}
	}()
	resultSet, err = q.Eval(ctx, options...)
	return resultSet, err
}

// getJWTAssertionKeys returns the public keys used to verify JWT assertions
// issued by this Pomerium. If the signing key cannot be parsed, an empty key
// set is returned, so no JWT assertion verifies.
func getJWTAssertionKeys(ctx context.Context, cfg *evaluatorConfig) jose.JSONWebKeySet {
	var keys jose.JSONWebKeySet
	jwks, err := cryptutil.PublicJWKsFromBytes(cfg.SigningKey)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("authorize: invalid signing key, JWT assertions will not be carried over")
		return keys
	}
	for _, k := range jwks {
		keys.Keys = append(keys.Keys, *k)
	}
	return keys
}
