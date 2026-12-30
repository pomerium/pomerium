package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

// ErrCustomRego is returned for a policy that has handwritten Rego.
var ErrCustomRego = errors.New("custom Rego is not supported; rewrite it as PPL or CEL")

// A CompiledPolicy is the policy of a route, ready to evaluate.
type CompiledPolicy struct {
	Route          engine.Policy // the rules of the route, then those of SubPolicies
	SubPolicies    []*SubPolicy  // the policies attached to the route that have rules
	UpstreamTunnel engine.Policy // nil if there is none
}

// Compile compiles every rule that applies to the route.
func (p *Policy) Compile(compiler *engine.Compiler, requireClientCertificate bool) (*CompiledPolicy, error) {
	out := new(CompiledPolicy)
	var attached, tunnel []engine.Source
	for i := range p.SubPolicies {
		sp := &p.SubPolicies[i]
		name := fmt.Sprintf("policy %s (%s)", sp.Name, sp.ID)
		if err := CheckRego(sp.SourcePPL != "", sp.Rego); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		} else if sp.SourcePPL == "" {
			continue
		}
		src, err := parser.ParseYAML(strings.NewReader(sp.SourcePPL))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		attached = append(attached, engine.Source{Name: name, Policy: src})
		out.SubPolicies = append(out.SubPolicies, sp)
	}
	if t := p.UpstreamTunnel; t != nil {
		hasSource := t.SSHPolicy != nil && t.SSHPolicy.Policy != nil
		if err := CheckRego(hasSource, t.SSHPolicyRego); err != nil {
			return nil, fmt.Errorf("upstream tunnel: %w", err)
		}
		if hasSource {
			tunnel = []engine.Source{{Name: "upstream tunnel", Policy: t.SSHPolicy.Policy}}
		}
	}

	all := slices.Concat(p.settingsInPPL(), attached, tunnel)
	if p.Policy != nil {
		all = append(all, engine.Source{Name: "the policy in the route", Policy: p.Policy.Policy})
	}
	if err := engine.CheckLanguage(all...); err != nil {
		return nil, err
	}
	usesCEL := slices.ContainsFunc(all, func(s engine.Source) bool { return s.HasCEL() })
	own := engine.Source{Name: "route", Policy: p.ownRules(usesCEL)}
	route := append([]engine.Source{own}, attached...)
	inCEL := slices.ContainsFunc(route, func(s engine.Source) bool { return s.HasCEL() })
	if requireClientCertificate && !inCEL {
		own.AddDefaultClientCertificateRule()
	}

	var err error
	if out.Route, err = compiler.Compile(route...); err != nil {
		return nil, err
	}
	if inCEL {
		out.Route.(*engine.CEL).RequireClientCertificate = requireClientCertificate
	}
	if len(tunnel) > 0 {
		out.UpstreamTunnel, err = compiler.Compile(tunnel...)
	}
	return out, err
}

// settingsInPPL returns the settings of a route that are short forms of PPL.
func (p *Policy) settingsInPPL() []engine.Source {
	var out []engine.Source
	for _, s := range []struct {
		name string
		n    int
	}{
		{"allowed_users", len(p.AllAllowedUsers())},
		{"allowed_domains", len(p.AllAllowedDomains())},
		{"allowed_idp_claims", len(p.AllAllowedIDPClaims())},
	} {
		if s.n > 0 {
			out = append(out, engine.Source{Name: s.name, Policy: &parser.Policy{Rules: []parser.Rule{{Action: parser.ActionAllow}}}})
		}
	}
	return out
}

// Rules returns the rules of the settings and the policy of a route, in the
// language of the route and without those of the policies attached to it.
func (p *Policy) Rules() *parser.Policy {
	return p.ownRules(p.HasCEL())
}

// The settings that turn something on have the same meaning in both languages.
func (p *Policy) ownRules(usesCEL bool) *parser.Policy {
	if !usesCEL {
		return p.ToPPL()
	}
	out := new(parser.Policy)
	for _, s := range []struct {
		on   bool
		rule string
	}{
		{p.AllowPublicUnauthenticatedAccess, `true`},
		{p.CORSAllowPreflight, `http.method == "OPTIONS" && http.header("Origin") != "" && http.header("Access-Control-Request-Method") != ""`},
		{p.AllowAnyAuthenticatedUser, `user.authenticated`},
	} {
		if s.on {
			out.Rules = append(out.Rules, parser.Rule{Action: parser.ActionAllow, CEL: s.rule})
		}
	}
	if p.Policy != nil && p.Policy.Policy != nil {
		out.Rules = append(out.Rules, p.Policy.Policy.Rules...)
	}
	return out
}

// generatedRE matches the start of every script the PPL compiler has produced
// since it began to report reasons in 2021. Handwritten Rego has no reason to
// start with an empty set of them.
var generatedRE = regexp.MustCompile(`^\s*package pomerium\.policy\s+(import rego\.v1\s+)?` +
	`default allow :?= \[false, set\(\)\]\s+default deny :?= \[false, set\(\)\]\s`)

// CheckRego allows the one script that a producer generated from the source it
// is next to. The script is not used. Any other script is custom.
func CheckRego(hasSource bool, rego []string) error {
	scripts := 0
	for _, r := range rego {
		if strings.TrimSpace(r) == "" {
			continue
		}
		scripts++
		if !hasSource || scripts > 1 || !IsGeneratedRego(r) {
			return ErrCustomRego
		}
	}
	return nil
}

// IsGeneratedRego reports whether a producer generated the script.
func IsGeneratedRego(script string) bool {
	return script == policy.DenyScript || generatedRE.MatchString(script)
}

// HasCEL reports whether any policy of the route has a CEL rule.
func (p *Policy) HasCEL() bool {
	has := func(ppl *PPLPolicy) bool { return ppl != nil && ppl.Policy.HasCEL() }
	return has(p.Policy) || p.UpstreamTunnel != nil && has(p.UpstreamTunnel.SSHPolicy) ||
		slices.ContainsFunc(p.SubPolicies, func(sp SubPolicy) bool {
			src, err := parser.ParseYAML(strings.NewReader(sp.SourcePPL))
			return err == nil && src.HasCEL()
		})
}

// OnlyEngine reports whether OPA cannot decide for the route.
func (p *Policy) OnlyEngine() bool {
	if p.Policy != nil && OnlyEngine(p.Policy.Policy, nil) {
		return true
	}
	if t := p.UpstreamTunnel; t != nil && t.SSHPolicy != nil && OnlyEngine(t.SSHPolicy.Policy, t.SSHPolicyRego) {
		return true
	}
	return slices.ContainsFunc(p.SubPolicies, func(sp SubPolicy) bool {
		if sp.SourcePPL == "" {
			return false
		}
		// The script beside a source that cannot be read may be left over from
		// an earlier one.
		src, err := parser.ParseYAML(strings.NewReader(sp.SourcePPL))
		return err != nil || OnlyEngine(src, sp.Rego)
	})
}

// OnlyEngine reports whether OPA cannot decide for a policy with these scripts:
// it has CEL, or a criterion that Core cannot generate a script for and nobody
// else has sent one. Custom Rego does not stand in for the generated script.
func OnlyEngine(p *parser.Policy, rego []string) bool {
	if p == nil {
		return false
	}
	return p.HasCEL() || slices.Contains(rego, policy.DenyScript) ||
		!slices.ContainsFunc(rego, IsGeneratedRego) && !policy.CanGenerateRego(p)
}

// ValidatePolicies compiles the policy of every route, so that a configuration
// with a policy that cannot be enforced is rejected as a whole. While OPA still
// decides, a policy that only OPA can run is accepted.
func (o *Options) ValidatePolicies() error {
	compiler, err := NewPolicyCompiler(o.DataSources)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	var errs error
	comparing := o.IsRuntimeFlagSet(RuntimeFlagPolicyCompareWithOPA)
	for p := range o.GetAllPolicies() {
		if comparing && !p.OnlyEngine() {
			continue
		}
		if _, err := p.Compile(compiler, false); err != nil {
			errs = errors.Join(errs, fmt.Errorf("config: route %s: %w", p.From, err))
		}
	}
	return errs
}

// TunnelPolicySource returns the source of an SSH tunnel policy. An older
// version that changes the policy does not know SshPolicySource and leaves it
// as it was, so that field counts only beside the script that came with it.
func TunnelPolicySource(t *configpb.UpstreamTunnel) string {
	if raw := t.GetSshPolicy().GetRaw(); len(raw) > 0 {
		return string(raw)
	}
	if slices.Contains(t.GetSshPolicyRego(), policy.DenyScript) {
		return t.GetSshPolicySource()
	}
	return ""
}

// SetTunnelPolicySource sets the source of an SSH tunnel policy. An older proxy
// that finds CEL in SshPolicy rejects its whole configuration, so a source with
// CEL goes in a field that it ignores.
func SetTunnelPolicySource(t *configpb.UpstreamTunnel, source string) {
	t.SshPolicy, t.SshPolicySource = nil, nil
	if source == "" {
		return
	}
	if ppl, err := parser.ParseYAML(strings.NewReader(source)); err == nil && ppl.HasCEL() {
		t.SshPolicySource = &source
		return
	}
	t.SshPolicy = &configpb.PPLPolicy{Raw: []byte(source)}
}
