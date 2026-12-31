package evaluator

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/contextutil"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

// PolicyRequest is the input to policy evaluation.
type PolicyRequest struct {
	HTTP                     RequestHTTP    `json:"http"`
	SSH                      RequestSSH     `json:"ssh"`
	MCP                      RequestMCP     `json:"mcp"`
	Session                  RequestSession `json:"session"`
	IsValidClientCertificate bool           `json:"is_valid_client_certificate"`
	// ClientCertificateVerified is false if no certificate is required.
	ClientCertificateVerified bool `json:"-"`

	lookup engine.Lookup // reads the store if it is nil
}

// PolicyResponse is the result of evaluating a policy.
type PolicyResponse struct {
	Allow, Deny RuleResult
	Traces      []contextutil.PolicyEvaluationTrace
	Explanation string   // set if the evaluator explains its decisions
	Errors      []string // facts that were not known and expressions that failed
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

func answer(allow, deny RuleResult) engine.Answer {
	d := engine.Decision{
		Allow: engine.Result{Value: allow.Value, Reasons: allow.Reasons},
		Deny:  engine.Result{Value: deny.Value, Reasons: deny.Reasons},
	}
	return d.Answer()
}

// NewRuleResult creates a new RuleResult.
func NewRuleResult(value bool, reasons ...criteria.Reason) RuleResult {
	return RuleResult{
		Value:          value,
		Reasons:        criteria.NewReasons(reasons...),
		AdditionalData: map[string]any{},
	}
}

// A PolicyEvaluator evaluates the policies attached to a route.
type PolicyEvaluator struct {
	store          *store.Store
	policy         *config.CompiledPolicy
	policyChecksum uint64
	explain        bool
}

// NewPolicyEvaluator creates a new PolicyEvaluator.
func NewPolicyEvaluator(
	_ context.Context, store *store.Store, configPolicy *config.Policy,
	addDefaultClientCertificateRule bool,
) (*PolicyEvaluator, error) {
	create, err := NewPolicyEvaluatorFactory(nil, addDefaultClientCertificateRule)
	if err != nil {
		return nil, err
	}
	return create(store, configPolicy)
}

// NewPolicyEvaluatorFactory returns a function that creates evaluators which
// share a compiler.
func NewPolicyEvaluatorFactory(
	sources []config.DataSource, addDefaultClientCertificateRule bool,
) (func(*store.Store, *config.Policy) (*PolicyEvaluator, error), error) {
	compiler, err := config.NewPolicyCompiler(sources)
	if err != nil {
		return nil, err
	}
	return func(store *store.Store, configPolicy *config.Policy) (*PolicyEvaluator, error) {
		compiled, err := configPolicy.Compile(compiler, addDefaultClientCertificateRule)
		if err != nil {
			return nil, err
		}
		return &PolicyEvaluator{store: store, policy: compiled, policyChecksum: configPolicy.PolicyChecksum()}, nil
	}, nil
}

// Evaluate evaluates the policies.
func (e *PolicyEvaluator) Evaluate(ctx context.Context, req *PolicyRequest) (*PolicyResponse, error) {
	return e.EvaluateAt(ctx, req, time.Now())
}

// EvaluateAt evaluates the policies as of a time.
func (e *PolicyEvaluator) EvaluateAt(ctx context.Context, req *PolicyRequest, now time.Time) (res *PolicyResponse, err error) {
	ctx, span := trace.Continue(ctx, "authorize.PolicyEvaluator.Evaluate")
	defer span.End()
	defer func() {
		if p := recover(); p != nil {
			res, err = nil, fmt.Errorf("authorize: panic evaluating policy: %v", p)
		}
	}()

	policy, attached := e.policy.Route, e.policy.SubPolicies
	switch req.SSH.EvalMode {
	case EvalModeDefault:
	case EvalModeReverseTunnel:
		if policy, attached = e.policy.UpstreamTunnel, nil; policy == nil {
			return NewPolicyResponse(), nil
		}
	default:
		return nil, fmt.Errorf("authorize: invalid eval mode: %d", req.SSH.EvalMode)
	}
	facts := e.facts(ctx, req, now)
	d := policy.Evaluate(facts)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	res = &PolicyResponse{Allow: newRuleResult(d.Allow), Deny: newRuleResult(d.Deny)}
	if !d.Allowed() && len(d.Allow.Errors)+len(d.Deny.Errors) > 0 {
		res.Errors = slices.Concat(d.Allow.Errors, d.Deny.Errors)
	}
	if e.explain {
		res.Explanation = engine.Explain(policy, facts).String()
	}
	for i, p := range d.Policies {
		t := contextutil.PolicyEvaluationTrace{Allow: p.Allow, Deny: p.Deny}
		if i > 0 { // the first is the route itself
			sp := attached[i-1]
			t.ID, t.Explanation, t.Remediation = sp.ID, sp.Explanation, sp.Remediation
		}
		res.Traces = append(res.Traces, t)
	}
	return res, nil
}

func newRuleResult(r engine.Result) RuleResult {
	out := RuleResult{Value: r.Value, Reasons: r.Reasons, AdditionalData: map[string]any{}}
	if r.DeviceType != "" {
		out.AdditionalData["device_type"] = r.DeviceType
	}
	return out
}

func (e *PolicyEvaluator) facts(ctx context.Context, req *PolicyRequest, now time.Time) *engine.Facts {
	r := &engine.Request{
		Now:       now,
		SessionID: req.Session.ID,
		HTTP:      req.HTTP,
		SSH: engine.SSH{
			Username:              req.SSH.Username,
			PublicKey:             req.SSH.PublicKey,
			AccessRequestApproved: req.SSH.AccessRequestApproved,
		},
		MCP:                    engine.MCP{Method: req.MCP.Method},
		ValidClientCertificate: req.IsValidClientCertificate,

		VerifiedClientCertificate: req.ClientCertificateVerified,
	}
	if call := req.MCP.ToolCall; call != nil {
		r.MCP.ToolCall, r.MCP.Tool, r.MCP.Arguments = true, call.Name, call.Arguments
	}
	lookup := req.lookup
	if lookup == nil {
		lookup = e.store.LookupDataBrokerRecord
	}
	return engine.NewFacts(ctx, r, lookup)
}
