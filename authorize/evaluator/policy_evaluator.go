package evaluator

import (
	"context"
	"errors"
	"fmt"
	"maps"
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

type MergeOperator string

const (
	MergeOperatorNone MergeOperator = ""
	MergeOperatorOr   MergeOperator = "or"
	MergeOperatorAnd  MergeOperator = "and"
)

// PolicyRequest is the input to policy evaluation.
type PolicyRequest struct {
	HTTP                     RequestHTTP    `json:"http"`
	SSH                      RequestSSH     `json:"ssh"`
	MCP                      RequestMCP     `json:"mcp"`
	Session                  RequestSession `json:"session"`
	IsValidClientCertificate bool           `json:"is_valid_client_certificate"`
}

// PolicyResponse is the result of evaluating a policy.
type PolicyResponse struct {
	Allow, Deny RuleResult
	Traces      []contextutil.PolicyEvaluationTrace
}

type PolicyResponses []*PolicyResponse

func (prs PolicyResponses) Merge() *PolicyResponse {
	allAllowResults := make([]*RuleResult, 0, len(prs))
	allDenyResults := make([]*RuleResult, 0, len(prs))
	allTraces := make([]contextutil.PolicyEvaluationTrace, 0, len(prs))
	for _, pr := range prs {
		allAllowResults = append(allAllowResults, &pr.Allow)
		allDenyResults = append(allDenyResults, &pr.Deny)
		allTraces = append(allTraces, pr.Traces...)
	}
	return &PolicyResponse{
		Allow:  MergeRuleResultsWithOr(allAllowResults),
		Deny:   MergeRuleResultsWithOr(allDenyResults),
		Traces: allTraces,
	}
}

// NewPolicyResponse creates a new PolicyResponse.
func NewPolicyResponse() *PolicyResponse {
	return &PolicyResponse{
		Allow: NewRuleResult(false),
		Deny:  NewRuleResult(false),
	}
}

// A RuleResult is the result of evaluating a set of rules and combining
// them using a logical operator.
type RuleResult struct {
	Value          bool
	Reasons        criteria.Reasons
	AdditionalData map[string]any

	MergeOperator    MergeOperator
	MergedComponents []*RuleResult
}

// Returns true if the current value of the result is contingent upon the
// presence of a specific reason. Returns true if the result would instead be
// 'passValue' if not for the given reason, otherwise false. If the result is
// already 'passValue' or the given reason is not present, returns false.
func (rr *RuleResult) Contingent(passValue bool, reason criteria.Reason) bool {
	if rr.Value == passValue || !rr.Reasons.Has(reason) {
		return false
	}

	switch {
	case rr.MergeOperator == MergeOperatorOr && passValue == true,
		rr.MergeOperator == MergeOperatorAnd && passValue == false:
		// Check if there is at least one component with exactly 1 reason matching
		// the given reason, and value != passValue
		for _, c := range rr.MergedComponents {
			if c.Contingent(passValue, reason) {
				return true
			}
		}
		return false
	case rr.MergeOperator == MergeOperatorOr && passValue == false,
		rr.MergeOperator == MergeOperatorAnd && passValue == true:
		// If the pass value is true and the components were merged with &&, check
		// if they all have exactly 1 reason matching the given reason. If the
		// merged result has exactly 1 reason then this can be inferred. Even if
		// there are more than 1 component results with value != passValue, if they
		// all have the same reason then removing it would flip the value for all
		// such results.
		//
		// If the pass value is false and the components are merged with ||, then
		// any component with value==true results in a failure, but if there only
		// exist components with value==true and exactly 1 reason matching the given
		// reason then removing that reason would flip the value for all such
		// results.
		//
		// If there is only one combined reason, then because the combined reasons
		// are collected from only the components matching the combined value,
		// it must have a single effective reason matching the combined reason
		if len(rr.Reasons) == 1 {
			return true
		}
		// If there is more than one reason then we must inspect the merged
		// components
		// TODO: does this also apply if the given reason is present for merged
		// components where value == passValue (i.e. could discarded reasons become
		// valid again)

		result := false
		for _, c := range rr.MergedComponents {
			if c.Value == passValue {
				continue
			}
			if !c.Contingent(passValue, reason) {
				return false
			} else {
				result = true
			}
		}
		return result
	case rr.MergeOperator == MergeOperatorNone:
		return len(rr.Reasons) == 1
	default:
		panic("invalid merge operator: " + rr.MergeOperator)
	}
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
func MergeRuleResultsWithOr(results []*RuleResult) RuleResult {
	merged := RuleResult{
		Value:            false,
		Reasons:          criteria.Reasons{},
		AdditionalData:   map[string]any{},
		MergeOperator:    MergeOperatorOr,
		MergedComponents: results,
	}

	var trueResults, falseResults []*RuleResult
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
	preparedQuery rego.PreparedEvalQuery
	script        string
	id            string
	explanation   string
	remediation   string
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

func evaluateQueries(ctx context.Context, req *PolicyRequest, queries []policyQuery) (PolicyResponses, error) {
	responses := make(PolicyResponses, 0, len(queries))
	for _, query := range queries {
		r, err := evaluateQuery(ctx, req, query)
		if err != nil {
			return nil, err
		}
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
	// reqData, _ := json.MarshalIndent(req, "", " ")
	// fmt.Fprintf(os.Stdout, "===%s\n---\n%s\n===\n", query.script, string(reqData))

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

	allowResults, denyResults, err := decodeRuleResultSets(rs[0].Bindings)
	if err != nil {
		return nil, fmt.Errorf("error decoding policy response: %w", err)
	}
	allow := MergeRuleResultsWithOr(allowResults)
	deny := MergeRuleResultsWithOr(denyResults)
	return &PolicyResponse{
		Allow: allow,
		Deny:  deny,
		Traces: []contextutil.PolicyEvaluationTrace{
			{
				ID:          query.id,
				Explanation: query.explanation,
				Remediation: query.remediation,
				Allow:       allow.Value,
				Deny:        deny.Value,
			},
		},
	}, nil
}

func decodeRuleResultSets(vars rego.Vars) ([]*RuleResult, []*RuleResult, error) {
	m, ok := vars["result"].(map[string]any)
	if !ok {
		return nil, nil, errors.New("no result")
	}

	var allowResults []*RuleResult
	if vs, ok := m["allow"].([]any); ok {
		for _, v := range vs {
			result, err := decodeRuleResult(v)
			if err != nil {
				return nil, nil, fmt.Errorf("error decoding allow result: %w", err)
			}
			allowResults = append(allowResults, result)
		}
	}
	var denyResults []*RuleResult
	if vs, ok := m["deny"].([]any); ok {
		for _, v := range vs {
			result, err := decodeRuleResult(v)
			if err != nil {
				return nil, nil, fmt.Errorf("error decoding deny result: %w", err)
			}
			denyResults = append(denyResults, result)
		}
	}

	return allowResults, denyResults, nil
}

func decodeRuleResult(v any) (*RuleResult, error) {
	var result RuleResult
	switch v := v.(type) {
	case []any:
		switch len(v) {
		case 5:
			mergeOpStr, ok := v[3].(string)
			if !ok {
				return nil, fmt.Errorf("expecting element 3 of array to have type string, got %#T", v[3])
			}
			result.MergeOperator = MergeOperator(mergeOpStr)

			if objs, ok := v[4].([]any); ok {
				for i, obj := range objs {
					res, err := decodeRuleResult(obj)
					if err != nil {
						return nil, fmt.Errorf("error decoding component %d: %w", i, err)
					}
					result.MergedComponents = append(result.MergedComponents, res)
				}
			} else {
				return nil, fmt.Errorf("expecting element 4 of array to have type string, got %#T", v[4])
			}

			fallthrough
		case 3:
			var ok bool
			result.AdditionalData, ok = v[2].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("expecting element 2 of array to have type map[string]any, got %#T", v[2])
			}

			fallthrough
		case 2:
			if v, ok := v[1].([]any); ok {
				result.Reasons = make(criteria.Reasons, len(v))
				for _, vv := range v {
					result.Reasons.Add(criteria.Reason(fmt.Sprint(vv)))
				}
			} else {
				return nil, fmt.Errorf("expecting element 1 of array to have type []any, got %#T", v[1])
			}

			fallthrough
		case 1:
			var ok bool
			result.Value, ok = v[0].(bool)
			if !ok {
				return nil, fmt.Errorf("expecting element 0 of array to have type bool, got %#T", v[0])
			}
		default:
			return nil, fmt.Errorf("expecting array with 2, 3, or 5 entries, got array with %d entries", len(v))
		}
	default:
		return nil, fmt.Errorf("expecting array, got %#T", v)
	}

	return &result, nil
}
