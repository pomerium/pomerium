package evaluator

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/pkg/policy/engine"
)

// compareWithOPA wraps create for the release before the engine takes over. OPA
// decides, and the engine evaluates the same request to log where it differs.
// A route that OPA cannot decide is left to the engine.
func compareWithOPA(
	ctx context.Context,
	create func(*store.Store, *config.Policy) (*PolicyEvaluator, error),
	addDefaultClientCertificateRule bool,
) func(*store.Store, *config.Policy) (*PolicyEvaluator, error) {
	return func(store *store.Store, p *config.Policy) (*PolicyEvaluator, error) {
		e, err := create(store, p)
		if p.OnlyEngine() {
			return e, err
		}
		if err != nil {
			event := log.Ctx(ctx).Warn().Err(err).Str("route", p.From)
			if errors.Is(err, config.ErrCustomRego) {
				event.Msg("authorize: this route has custom Rego, which a later release refuses")
			} else {
				event.Msg("authorize: a later release refuses this route's policy")
			}
			e = &PolicyEvaluator{store: store, policyChecksum: p.PolicyChecksum()}
		}
		e.route = p.From
		e.opa, err = NewOPAPolicyEvaluator(ctx, store, p, addDefaultClientCertificateRule)
		return e, err
	}
}

func (e *PolicyEvaluator) evaluateBoth(ctx context.Context, req *PolicyRequest, now time.Time) (*PolicyResponse, error) {
	res, err := e.opa.EvaluateAt(ctx, req, now)
	if e.policy == nil || ctx.Err() != nil {
		return res, err
	}
	opa, opaReasons := summarize(res, err)
	ours, ourReasons := summarize(e.evaluate(ctx, req, now))
	if opa != ours || !slices.Equal(opaReasons, ourReasons) {
		log.Ctx(ctx).Warn().
			Str("route", e.route).
			Str("opa", string(opa)).Strs("opa-reasons", opaReasons).
			Str("engine", string(ours)).Strs("engine-reasons", ourReasons).
			Msg("authorize: the policy engines disagree")
	}
	return res, err
}

// summarize returns the answer, and the reasons that authorize would report.
func summarize(res *PolicyResponse, err error) (engine.Answer, []string) {
	if err != nil {
		return "error", nil
	}
	switch a := answer(res.Allow, res.Deny); a {
	case engine.AnswerCertificate, engine.AnswerDenied:
		return a, res.Deny.Reasons.Strings()
	case engine.AnswerGrant, engine.AnswerNotAllowed:
		return a, res.Allow.Reasons.Strings()
	default:
		return a, nil
	}
}
