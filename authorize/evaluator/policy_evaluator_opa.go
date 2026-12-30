package evaluator

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"time"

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

type policyQuery struct {
	rego.PreparedEvalQuery
	script      string
	id          string
	explanation string
	remediation string
}

func (q policyQuery) checksum() string {
	return fmt.Sprintf("%x", cryptutil.Hash("script", []byte(q.script)))
}

func (q *policyQuery) prepareQuery(ctx context.Context, store *store.Store) error {
	log.Ctx(ctx).
		Trace().
		Str("script", q.script).
		Msg("authorize: rego script for policy evaluation")

	r := rego.New(
		rego.Store(store),
		rego.Module("pomerium.policy", q.script),
		rego.Query("result = data.pomerium.policy"),
		rego.EnablePrintStatements(true),
		getGoogleCloudServerlessHeadersRegoOption,
		criteria.SSHVerifyUserCert,
		store.GetDataBrokerRecordOption(),
		criteria.EmailDomainFunction, // only for previously distributed rego
	)

	pq, err := r.PrepareForEval(ctx)
	// if no package is in the src, add it
	if err != nil && strings.Contains(err.Error(), "package expected") {
		r := rego.New(
			rego.Store(store),
			rego.Module("pomerium.policy", "package pomerium.policy\n\n"+q.script),
			rego.Query("result = data.pomerium.policy"),
			rego.EnablePrintStatements(true),
			getGoogleCloudServerlessHeadersRegoOption,
			criteria.SSHVerifyUserCert,
			store.GetDataBrokerRecordOption(),
			criteria.EmailDomainFunction, // only for previously distributed rego
		)
		pq, err = r.PrepareForEval(ctx)
	}
	if err != nil {
		return err
	}

	q.PreparedEvalQuery = pq
	return nil
}

// An OPAPolicyEvaluator is the evaluator this prototype replaces. It is the
// reference for comparisons.
type OPAPolicyEvaluator struct {
	queries             []policyQuery
	upstreamTunnelQuery []policyQuery
}

// NewOPAPolicyEvaluator creates a new OPAPolicyEvaluator.
func NewOPAPolicyEvaluator(
	ctx context.Context, store *store.Store, configPolicy *config.Policy,
	addDefaultClientCertificateRule bool,
) (*OPAPolicyEvaluator, error) {
	ctx = log.WithContext(ctx, func(c zerolog.Context) zerolog.Context {
		return c.
			Str("from", configPolicy.From).
			Interface("to", configPolicy.To)
	})

	e := new(OPAPolicyEvaluator)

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
func (e *OPAPolicyEvaluator) Evaluate(ctx context.Context, req *PolicyRequest) (*PolicyResponse, error) {
	return e.EvaluateAt(ctx, req, time.Now())
}

// EvaluateAt evaluates the policy rego scripts as of a time.
func (e *OPAPolicyEvaluator) EvaluateAt(ctx context.Context, req *PolicyRequest, now time.Time) (*PolicyResponse, error) {
	switch req.SSH.EvalMode {
	case EvalModeDefault:
		return evaluateQueries(ctx, req, e.queries, now)
	case EvalModeReverseTunnel:
		return evaluateQueries(ctx, req, e.upstreamTunnelQuery, now)
	default:
		panic("invalid eval mode")
	}
}

func evaluateQueries(ctx context.Context, req *PolicyRequest, queries []policyQuery, now time.Time) (*PolicyResponse, error) {
	res := NewPolicyResponse()
	// run each query and merge the results
	for _, query := range queries {
		o, err := evaluateQuery(ctx, req, query, now)
		if err != nil {
			return nil, err
		}
		res.Allow = MergeRuleResultsWithOr(res.Allow, o.Allow)
		res.Deny = MergeRuleResultsWithOr(res.Deny, o.Deny)
		res.Traces = append(res.Traces, contextutil.PolicyEvaluationTrace{
			ID:          query.id,
			Explanation: query.explanation,
			Remediation: query.remediation,
			Allow:       o.Allow.Value,
			Deny:        o.Deny.Value,
		})
	}
	return res, nil
}

func evaluateQuery(ctx context.Context, req *PolicyRequest, query policyQuery, now time.Time) (*PolicyResponse, error) {
	ctx, span := trace.Continue(ctx, "authorize.PolicyEvaluator.evaluateQuery")
	defer span.End()
	span.SetAttributes(attribute.String("script_checksum", query.checksum()))

	rs, err := safeEval(ctx, query.PreparedEvalQuery,
		rego.EvalInput(req),
		rego.EvalTime(now),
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
