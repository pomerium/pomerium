package evaluator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"

	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/attribute"

	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/pkg/contextutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

// PolicyRequest is the input to policy evaluation.
type PolicyRequestNonSessionParams struct {
	HTTP                     RequestHTTP `json:"http"`
	SSH                      RequestSSH  `json:"ssh"`
	MCP                      RequestMCP  `json:"mcp"`
	IsValidClientCertificate bool        `json:"is_valid_client_certificate"`
}

type PolicyRequest struct {
	PolicyRequestNonSessionParams
	Session RequestSession `json:"session"`
}

// PolicyResponse is the result of evaluating a policy.
type PolicyResponse struct {
	Allow, Deny RuleResult
	Traces      []contextutil.PolicyEvaluationTrace
}

type PolicyResponses []*PolicyResponse

func (prs PolicyResponses) Merge() *PolicyResponse {
	res := NewPolicyResponse()
	for _, pr := range prs {
		res.Allow = MergeRuleResultsWithOr(res.Allow, pr.Allow)
		res.Deny = MergeRuleResultsWithOr(res.Deny, pr.Deny)
		res.Traces = append(res.Traces, pr.Traces...)
	}
	return res
}

// NewPolicyResponse creates a new PolicyResponse.
func NewPolicyResponse() *PolicyResponse {
	return &PolicyResponse{
		Allow: NewRuleResult(false),
		Deny:  NewRuleResult(false),
	}
}

// A RuleResult is the result of evaluating a rule.
type RuleResult struct {
	Value          bool
	Reasons        criteria.Reasons
	AdditionalData map[string]any
}

// NewRuleResult creates a new RuleResult.
func NewRuleResult(value bool, reasons ...criteria.Reason) RuleResult {
	return RuleResult{
		Value:          value,
		Reasons:        criteria.NewReasons(reasons...),
		AdditionalData: map[string]any{},
	}
}

// MergeRuleResultsWithOr merges all the results using `or`.
func MergeRuleResultsWithOr(results ...RuleResult) RuleResult {
	merged := NewRuleResult(false)

	var trueResults, falseResults []RuleResult
	for _, result := range results {
		if result.Value {
			trueResults = append(trueResults, result)
		} else {
			falseResults = append(falseResults, result)
		}
	}

	if len(trueResults) > 0 {
		merged.Value = true
		for _, result := range trueResults {
			merged.Reasons = merged.Reasons.Union(result.Reasons)
			maps.Copy(merged.AdditionalData, result.AdditionalData)
		}
	} else {
		merged.Value = false
		for _, result := range falseResults {
			merged.Reasons = merged.Reasons.Union(result.Reasons)
			maps.Copy(merged.AdditionalData, result.AdditionalData)
		}
	}

	return merged
}

type policyQuery struct {
	preparedQuery        rego.PreparedEvalQuery
	preparedPartialQuery rego.PreparedEvalQuery
	script               string
	id                   string
	explanation          string
	remediation          string
}

func (q policyQuery) checksum() string {
	return fmt.Sprintf("%x", cryptutil.Hash("script", []byte(q.script)))
}

func (q *policyQuery) prepareQuery(ctx context.Context, store *store.Store) error {
	parsedModule, err := ast.ParseModule("pomerium.policy", q.script)
	if err != nil && strings.Contains(err.Error(), "package expected") {
		parsedModule, err = ast.ParseModule("pomerium.policy", "package pomerium.policy\n\n"+q.script)
		if err != nil {
			return err
		}
	}
	regoOpts := []func(*rego.Rego){
		rego.Store(store),
		rego.ParsedModule(parsedModule),
		rego.EnablePrintStatements(true),
		getGoogleCloudServerlessHeadersRegoOption,
		criteria.SSHVerifyUserCert,
		store.GetDataBrokerRecordOption(),
		criteria.EmailDomainFunction,
	}
	r := rego.New(
		append(
			regoOpts,
			rego.Query("result = data.pomerium.policy"),
		)...,
	)

	pq, err := r.PrepareForEval(ctx)
	if err != nil {
		return err
	}

	q.preparedQuery = pq

	return nil
}

// A PolicyEvaluator evaluates policies.
type PolicyEvaluator struct {
	queries             []policyQuery
	upstreamTunnelQuery []policyQuery
	policyChecksum      uint64
}

// NewPolicyEvaluator creates a new PolicyEvaluator.
func NewPolicyEvaluator(
	ctx context.Context, store *store.Store, configPolicy *config.Policy,
	addDefaultClientCertificateRule bool,
) (*PolicyEvaluator, error) {
	ctx = log.WithContext(ctx, func(c zerolog.Context) zerolog.Context {
		return c.
			Str("from", configPolicy.From).
			Interface("to", configPolicy.To)
	})

	e := new(PolicyEvaluator)
	e.policyChecksum = configPolicy.Checksum()

	// generate the base rego script for the policy
	ppl := configPolicy.ToPPL()
	if addDefaultClientCertificateRule {
		ppl.AddDefaultClientCertificateRule()
	}
	base, err := policy.GenerateRegoFromPolicy(ppl)
	if err != nil {
		return nil, err
	}

	e.queries = []policyQuery{{
		script: base,
	}}

	// add any custom rego
	for _, sp := range configPolicy.SubPolicies {
		for _, src := range sp.Rego {
			if src == "" {
				continue
			}

			e.queries = append(e.queries, policyQuery{
				script:      src,
				id:          sp.ID,
				explanation: sp.Explanation,
				remediation: sp.Remediation,
			})
		}
	}

	// for each script, create a rego and prepare a query.
	for i := range e.queries {
		if err := e.queries[i].prepareQuery(ctx, store); err != nil {
			return nil, err
		}
	}

	// prepare any upstream policy for evaluation as well

	if configPolicy.UpstreamTunnel != nil && len(configPolicy.UpstreamTunnel.SSHPolicyRego) > 0 {
		for _, r := range configPolicy.UpstreamTunnel.SSHPolicyRego {
			q := policyQuery{script: r}
			if err := q.prepareQuery(ctx, store); err != nil {
				return nil, err
			}
			e.upstreamTunnelQuery = append(e.upstreamTunnelQuery, q)
		}
	} else if ppl := configPolicy.UpstreamTunnelPPL(); ppl != nil {
		r, err := policy.GenerateRegoFromPolicy(ppl)
		if err != nil {
			return nil, err
		}
		q := policyQuery{script: r}
		if err := q.prepareQuery(ctx, store); err != nil {
			return nil, err
		}
		e.upstreamTunnelQuery = []policyQuery{q}
	}

	return e, nil
}

// Evaluate evaluates the policy rego scripts.
func (e *PolicyEvaluator) Evaluate(ctx context.Context, req *PolicyRequest) (PolicyResponses, error) {
	switch req.SSH.EvalMode {
	case EvalModeDefault:
		return evaluateQueries(ctx, req, e.queries)
	case EvalModeReverseTunnel:
		return evaluateQueries(ctx, req, e.upstreamTunnelQuery)
	default:
		panic("invalid eval mode")
	}
}

// EvaluateWithoutSession evaluates the policy, omitting session information,
// to determine which of the following cases apply:
//   - the request would be allowed without any session
//   - the request would be denied with or without a session for an unrelated
//     reason
//   - the request would be denied without a session because one is required,
//     but the session info is required to determine the ultimate outcome
type ResultType int

const (
	RequestAllowedWithoutSession ResultType = iota
	RequestDeniedWithOrWithoutSession
	Indeterminate
)

type EvaluateWithoutSessionResponse struct {
	Type    ResultType
	Reasons criteria.Reasons
}

func (e *PolicyEvaluator) EvaluateWithoutSession(ctx context.Context, req *PolicyRequestNonSessionParams) (EvaluateWithoutSessionResponse, error) {
	if len(e.queries) == 0 {
		return EvaluateWithoutSessionResponse{}, errors.New("no policies to evaluate")
	}
	pr := PolicyRequest{
		PolicyRequestNonSessionParams: *req,
	}
	allowResults := make([]RuleResult, 0, len(e.queries))
	denyResults := make([]RuleResult, 0, len(e.queries))
	for _, query := range e.queries {
		o, err := evaluateQuery(ctx, &pr, query)
		if err != nil {
			return EvaluateWithoutSessionResponse{}, err
		}
		allowResults = append(allowResults, o.Allow)
		denyResults = append(denyResults, o.Deny)
	}

	hasAllowTrue := false
	hasAllowIndeterminate := false
	hasAllowFalse := false
	allowWhyFalse := criteria.Reasons{}

	for _, allow := range allowResults {
		// Note: user-unauthenticated can appear when deny.Value=false or when
		// allow.Value==true, e.g.
		//   deny: { and: [{ email: ... }] }
		// will return [false, {"user-unauthenticated"}] in partial eval, and
		//   allow: { not: [{ email: ... }] }
		// will return [true, {"user-unauthenticated"}] in partial eval
		if allow.Value {
			if allow.Reasons.Has(criteria.ReasonUserUnauthenticated) {
				hasAllowIndeterminate = true
			} else {
				hasAllowTrue = true
			}
		} else {
			if len(allow.Reasons) == 1 && allow.Reasons.Has(criteria.ReasonUserUnauthenticated) {
				hasAllowIndeterminate = true
			} else {
				hasAllowFalse = true
				for reason := range allow.Reasons {
					if reason == criteria.ReasonUserUnauthenticated {
						continue
					}
					allowWhyFalse.Add(reason)
				}
			}
		}
	}

	hasDenyTrue := false
	denyWhyTrue := criteria.Reasons{}
	hasDenyIndeterminate := false

	for _, deny := range denyResults {
		if len(deny.Reasons) == 1 && deny.Reasons.Has(criteria.ReasonUserUnauthenticated) {
			hasDenyIndeterminate = true
		} else if deny.Value {
			hasDenyTrue = true
			for reason := range deny.Reasons {
				if reason == criteria.ReasonUserUnauthenticated {
					continue
				}
				denyWhyTrue.Add(reason)
			}
		}
	}

	if hasDenyTrue {
		return EvaluateWithoutSessionResponse{
			Type:    RequestDeniedWithOrWithoutSession,
			Reasons: denyWhyTrue,
		}, nil
	}
	if hasDenyIndeterminate {
		if !hasAllowTrue && !hasAllowIndeterminate && hasAllowFalse {
			return EvaluateWithoutSessionResponse{
				Type:    RequestDeniedWithOrWithoutSession,
				Reasons: allowWhyFalse,
			}, nil
		}
		return EvaluateWithoutSessionResponse{
			Type: Indeterminate,
		}, nil
	}
	// request was not denied, now check if it is allowed

	if hasAllowTrue {
		return EvaluateWithoutSessionResponse{
			Type: RequestAllowedWithoutSession,
		}, nil
	}
	if hasAllowIndeterminate {
		return EvaluateWithoutSessionResponse{
			Type: Indeterminate,
		}, nil
	}
	if hasAllowFalse {
		return EvaluateWithoutSessionResponse{
			Type:    RequestDeniedWithOrWithoutSession,
			Reasons: allowWhyFalse,
		}, nil
	}
	panic("unreachable")
}

func evaluateQueries(ctx context.Context, req *PolicyRequest, queries []policyQuery) (PolicyResponses, error) {
	responses := make(PolicyResponses, 0, len(queries))
	for _, query := range queries {
		r, err := evaluateQuery(ctx, req, query)
		if err != nil {
			return nil, err
		}
		r.Traces = append(r.Traces, contextutil.PolicyEvaluationTrace{
			ID:          query.id,
			Explanation: query.explanation,
			Remediation: query.remediation,
			Allow:       r.Allow.Value,
			Deny:        r.Deny.Value,
		})
		responses = append(responses, r)
	}
	return responses, nil
}

func evaluateQuery(ctx context.Context, req *PolicyRequest, query policyQuery) (*PolicyResponse, error) {
	ctx, span := trace.Continue(ctx, "authorize.PolicyEvaluator.evaluateQuery")
	defer span.End()
	span.SetAttributes(attribute.String("script_checksum", query.checksum()))
	// log.Ctx(ctx).
	// 	Trace().
	// 	Str("script", query.script).
	// 	Msg("authorize: rego script for policy evaluation")
	reqData, _ := json.MarshalIndent(req, "", " ")
	fmt.Fprintf(os.Stdout, "===%s\n---\n%s\n===\n", query.script, string(reqData))

	rs, err := safeEval(ctx, query.preparedQuery,
		rego.EvalInput(req),
		rego.EvalPrintHook(regoPrintHook{
			logger: *log.Logger(),
		}))
	if err != nil {
		return nil, fmt.Errorf("authorize: error evaluating policy.rego: %w", err)
	}

	if len(rs) == 0 {
		return nil, fmt.Errorf("authorize: unexpected empty result from evaluating policy.rego")
	}

	res := &PolicyResponse{
		Allow: getRuleResult("allow", rs[0].Bindings),
		Deny:  getRuleResult("deny", rs[0].Bindings),
	}
	return res, nil
}

// getRuleResult gets the rule result var. It expects a boolean, [boolean, []string] or [boolean, []string, object].
func getRuleResult(name string, vars rego.Vars) (result RuleResult) {
	result = NewRuleResult(false)

	m, ok := vars["result"].(map[string]any)
	if !ok {
		return result
	}

	switch t := m[name].(type) {
	case bool:
		result.Value = t
	case []any:
		switch len(t) {
		case 3:
			v, ok := t[2].(map[string]any)
			if ok {
				maps.Copy(result.AdditionalData, v)
			}
			fallthrough
		case 2:
			// fill in the reasons
			v, ok := t[1].([]any)
			if ok {
				for _, vv := range v {
					result.Reasons.Add(criteria.Reason(fmt.Sprint(vv)))
				}
			}
			fallthrough
		case 1:
			// fill in the value
			v, ok := t[0].(bool)
			if !ok {
				return result
			}
			result.Value = v
		}
	}

	return result
}
