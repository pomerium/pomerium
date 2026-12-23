// Package evaluator contains rego evaluators for evaluating authorize policy.
package evaluator

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/go-set/v3"
	"github.com/open-policy-agent/opa/rego"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/authorize/checkrequest"
	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/errgrouputil"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/telemetry/metrics"
	"github.com/pomerium/pomerium/pkg/contextutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/logfields"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

// Request contains the inputs needed for evaluation.
type RequestWithoutSession struct {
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
}
type Request struct {
	RequestWithoutSession
	Session RequestSession
}

// RequestHTTP is the HTTP field in the request.
type RequestHTTP struct {
	Method            string                `json:"method"`
	Host              string                `json:"host"`
	Hostname          string                `json:"hostname"`
	Path              string                `json:"path"`
	RawPath           string                `json:"raw_path"`
	RawQuery          string                `json:"raw_query"`
	URL               string                `json:"url"`
	Headers           map[string]string     `json:"headers"`
	ClientCertificate ClientCertificateInfo `json:"client_certificate"`
	IP                string                `json:"ip"`
	Body              string                `json:"body"`
}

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
type ClientCertificateInfo struct {
	// Presented is true if the client presented a certificate.
	Presented bool `json:"presented"`

	// Leaf contains the leaf client certificate (unvalidated).
	Leaf string `json:"leaf,omitempty"`

	// Intermediates contains the remainder of the client certificate chain as
	// it was originally presented by the client (unvalidated).
	Intermediates string `json:"intermediates,omitempty"`
}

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
}

func (r *Result) HasReason(reason criteria.Reason) bool {
	return r.Allow.Reasons.Has(reason) || r.Deny.Reasons.Has(reason)
}

// Returns true if the value of (pr.Allow.Value && !pr.Deny.Value) would remain
// the same regardless of the presence or absence of the given reason, along
// with the other reasons which cause the given reason to be ineffectual.
// Otherwise, returns false.
func (r *Result) TautologyWithRespectTo(reason criteria.Reason) (bool, criteria.Reasons) {
	allowWhyTrue := criteria.Reasons{}
	hasAllowTrue := false
	hasAllowIndeterminate := false
	hasAllowFalse := false
	allowWhyFalse := criteria.Reasons{}

	for _, allow := range r.Allow.MergedComponents {
		if allow.Value {
			// Note: if the reason is present in the "positive" reason list, we must
			// also check if the result is positive because of that reason.
			if allow.Reasons.Has(reason) && allow.Contingent(false, reason) {
				hasAllowIndeterminate = true
			} else {
				hasAllowTrue = true
				maps.Copy(allowWhyTrue, allow.Reasons)
			}
		} else {
			if allow.Contingent(true, reason) {
				hasAllowIndeterminate = true
			} else {
				hasAllowFalse = true
				for ar := range allow.Reasons {
					if ar == reason {
						continue
					}
					allowWhyFalse.Add(ar)
				}
			}
		}
	}

	hasDenyTrue := false
	denyWhyTrue := criteria.Reasons{}
	hasDenyIndeterminate := false

	for _, deny := range r.Deny.MergedComponents {
		if deny.Contingent(false, reason) {
			hasDenyIndeterminate = true
		} else if deny.Value {
			hasDenyTrue = true
			for dr := range deny.Reasons {
				if dr == reason {
					continue
				}
				denyWhyTrue.Add(dr)
			}
		} else if deny.Reasons.Has(reason) && deny.Contingent(true, reason) {
			hasDenyIndeterminate = true
		}
	}

	if hasDenyTrue {
		return true, denyWhyTrue
	}
	if hasDenyIndeterminate {
		if !hasAllowTrue && !hasAllowIndeterminate && hasAllowFalse {
			return true, allowWhyFalse
		}
		return false, nil
	}
	// request was not denied, now check if it is allowed

	if hasAllowTrue {
		return true, allowWhyTrue
	}
	if hasAllowIndeterminate {
		return false, nil
	}
	if hasAllowFalse {
		return true, allowWhyFalse
	}
	panic("unreachable")
}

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

	err := updateStore(store, cfg)
	if err != nil {
		return nil, err
	}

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
	e.policyEvaluators, err = getOrCreatePolicyEvaluators(ctx, cfg, store, cachedPolicyEvaluators)
	if err != nil {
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
		if p != nil && p.policyChecksum == configPolicy.Checksum() {
			m[id] = p
			reusedCount++
			continue
		}
		builders = append(builders, func(ctx context.Context) (*routeEvaluator, error) {
			evaluator, err := NewPolicyEvaluator(ctx, store, configPolicy, cfg.AddDefaultClientCertificateRule)
			if err != nil {
				return nil, fmt.Errorf("authorize: error building evaluator for route id=%s: %w", configPolicy.ID, err)
			}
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
		return nil, fmt.Errorf("authorize: error building policy evaluators")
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

// Evaluate evaluates the rego for the given policy and generates the identity headers.
func (e *Evaluator) Evaluate(ctx context.Context, req *Request) (*Result, error) {
	ctx, span := trace.Continue(ctx, "authorize.Evaluator.Evaluate")
	defer span.End()

	start := time.Now()

	eg, ctx := errgroup.WithContext(ctx)

	var policyOutput PolicyResponses
	eg.Go(func() error {
		if req.IsInternal {
			resp, err := e.evaluateInternal(ctx, req)
			if err != nil {
				return err
			}
			policyOutput = PolicyResponses{resp}
			return nil
		} else {
			var err error
			policyOutput, err = e.evaluatePolicy(ctx, req)
			if err != nil {
				return err
			}
			return nil
		}
	})

	var headersOutput *HeadersResponse
	eg.Go(func() error {
		var err error
		headersOutput, err = e.evaluateHeaders(ctx, req)
		return err
	})

	err := eg.Wait()
	if err != nil {
		return nil, err
	}

	merged := policyOutput.Merge()

	e.evaluationCount.Add(ctx, 1)
	if merged.Deny.Value {
		e.denyCount.Add(ctx, 1)
	} else if merged.Allow.Value {
		e.allowCount.Add(ctx, 1)
	}
	e.evaluationDuration.Record(ctx, time.Since(start).Milliseconds())

	res := &Result{
		Allow:               merged.Allow,
		Deny:                merged.Deny,
		Headers:             headersOutput.Headers,
		HeadersToRemove:     headersOutput.HeadersToRemove,
		DynamicMetadata:     headersOutput.DynamicMetadata,
		Traces:              merged.Traces,
		AdditionalLogFields: headersOutput.AdditionalLogFields,
	}
	return res, nil
}

// func (e *Evaluator) EvaluateWithoutSession(ctx context.Context, req *RequestWithoutSession) (EvaluateWithoutSessionResponse, error) {
// 	ctx, span := trace.Continue(ctx, "authorize.Evaluator.EvaluateWithoutSession")
// 	defer span.End()

// 	if req.IsInternal {
// 		var policyOutput EvaluateWithoutSessionResponse
// 		out, err := e.evaluateInternal(ctx, &Request{RequestWithoutSession: *req})
// 		if err != nil {
// 			return policyOutput, err
// 		}
// 		if out.Allow.Value {
// 			policyOutput.Type = RequestAllowedWithoutSession
// 			policyOutput.Reasons = out.Allow.Reasons
// 		} else if len(out.Allow.Reasons) == 1 && out.Allow.Reasons.Has(criteria.ReasonUserUnauthenticated) {
// 			policyOutput.Type = Indeterminate
// 		} else {
// 			return policyOutput, errors.New("unimplemented")
// 		}
// 		return policyOutput, nil
// 	}
// 	return e.evaluatePolicyWithoutSession(ctx, req)
// }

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

func (e *Evaluator) evaluatePolicy(ctx context.Context, req *Request) (PolicyResponses, error) {
	if req.Policy == nil {
		return PolicyResponses{
			&PolicyResponse{
				Deny: NewRuleResult(true, criteria.ReasonRouteNotFound),
			},
		}, nil
	}

	id, err := req.Policy.RouteID()
	if err != nil {
		return nil, fmt.Errorf("authorize: error computing policy route id: %w", err)
	}

	policyEvaluator, ok := e.policyEvaluators[id]
	if !ok {
		return PolicyResponses{
			&PolicyResponse{
				Deny: NewRuleResult(true, criteria.ReasonRouteNotFound),
			},
		}, nil
	}

	clientCA, err := e.getClientCA(req.Policy)
	if err != nil {
		return nil, err
	}

	isValidClientCertificate, err := isValidClientCertificate(
		clientCA, string(e.clientCRL), req.HTTP.ClientCertificate, e.clientCertConstraints,
	)
	if err != nil {
		return nil, fmt.Errorf("authorize: error validating client certificate: %w", err)
	}

	return policyEvaluator.Evaluate(ctx, &PolicyRequest{
		HTTP:                     req.HTTP,
		SSH:                      req.SSH,
		MCP:                      req.MCP,
		Session:                  req.Session,
		IsValidClientCertificate: isValidClientCertificate,
	})
}

// func (e *Evaluator) evaluatePolicyWithoutSession(ctx context.Context, req *RequestWithoutSession) (EvaluateWithoutSessionResponse, error) {
// 	if req.Policy == nil {
// 		return EvaluateWithoutSessionResponse{
// 			Type:    RequestDeniedWithOrWithoutSession,
// 			Reasons: criteria.NewReasons(criteria.ReasonRouteNotFound),
// 		}, nil
// 	}

// 	id, err := req.Policy.RouteID()
// 	if err != nil {
// 		return EvaluateWithoutSessionResponse{}, fmt.Errorf("authorize: error computing policy route id: %w", err)
// 	}

// 	policyEvaluator, ok := e.policyEvaluators[id]
// 	if !ok {
// 		return EvaluateWithoutSessionResponse{
// 			Type:    RequestDeniedWithOrWithoutSession,
// 			Reasons: criteria.NewReasons(criteria.ReasonRouteNotFound),
// 		}, nil
// 	}

// 	clientCA, err := e.getClientCA(req.Policy)
// 	if err != nil {
// 		return EvaluateWithoutSessionResponse{}, err
// 	}

// 	isValidClientCertificate, err := isValidClientCertificate(
// 		clientCA, string(e.clientCRL), req.HTTP.ClientCertificate, e.clientCertConstraints,
// 	)
// 	if err != nil {
// 		return EvaluateWithoutSessionResponse{}, fmt.Errorf("authorize: error validating client certificate: %w", err)
// 	}

// 	return policyEvaluator.EvaluateWithoutSession(ctx, &PolicyRequestNonSessionParams{
// 		HTTP:                     req.HTTP,
// 		SSH:                      req.SSH,
// 		MCP:                      req.MCP,
// 		IsValidClientCertificate: isValidClientCertificate,
// 	})
// }

func (e *Evaluator) evaluateHeaders(ctx context.Context, req *Request) (*HeadersResponse, error) {
	res, err := e.headersEvaluators.Evaluate(ctx, req)
	if err != nil {
		return nil, err
	}

	carryOverJWTAssertion(res.Headers, req.HTTP.Headers)

	return res, nil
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

func updateStore(store *store.Store, cfg *evaluatorConfig) error {
	jwk, err := getJWK(cfg)
	if err != nil {
		return fmt.Errorf("authorize: couldn't create signer: %w", err)
	}

	store.UpdateGoogleCloudServerlessAuthenticationServiceAccount(
		cfg.GoogleCloudServerlessAuthenticationServiceAccount,
	)
	store.UpdateJWTClaimHeaders(cfg.JWTClaimsHeaders)
	store.UpdateJWTGroupsFilter(cfg.JWTGroupsFilter)
	store.UpdateDefaultJWTIssuerFormat(cfg.DefaultJWTIssuerFormat)
	store.UpdateRoutePolicies(cfg.Policies)
	store.UpdateSigningKey(jwk)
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

// carryOverJWTAssertion copies assertion JWT from request to response
// note that src keys are expected to be http.CanonicalHeaderKey
func carryOverJWTAssertion(dst http.Header, src map[string]string) {
	jwtForKey := httputil.CanonicalHeaderKey(httputil.HeaderPomeriumJWTAssertionFor)
	jwtFor, ok := src[jwtForKey]
	if ok && jwtFor != "" {
		dst.Add(jwtForKey, jwtFor)
		return
	}
	jwtFor, ok = src[httputil.CanonicalHeaderKey(httputil.HeaderPomeriumJWTAssertion)]
	if ok && jwtFor != "" {
		dst.Add(jwtForKey, jwtFor)
	}
}
