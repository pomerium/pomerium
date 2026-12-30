package databroker

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/zeebo/xxh3"
	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

// A ConfigBundle is a collection of config entities stored in the databroker.
type ConfigBundle struct {
	KeyPairs map[string]*configpb.KeyPair
	Policies map[string]*configpb.Policy
	Routes   map[string]*configpb.Route
	Settings map[string]*configpb.Settings
}

// NewConfigBundle creates a new ConfigBundle.
func NewConfigBundle() *ConfigBundle {
	return &ConfigBundle{
		KeyPairs: make(map[string]*configpb.KeyPair),
		Policies: make(map[string]*configpb.Policy),
		Routes:   make(map[string]*configpb.Route),
		Settings: make(map[string]*configpb.Settings),
	}
}

// Snapshot takes a config bundle and converts it into a combined, denormalized
// config snapshot.
func (bundle *ConfigBundle) Snapshot(name string) *configpb.Config {
	return &configpb.Config{
		Name:     name,
		Routes:   bundle.snapshotAllRoutes(),
		Settings: bundle.snapshotAllSettings(),
	}
}

func (bundle *ConfigBundle) snapshotAllRoutes() []*configpb.Route {
	var routes []*configpb.Route
	routeIDs := slices.Sorted(maps.Keys(bundle.Routes))
	for _, routeID := range routeIDs {
		routes = append(routes, bundle.snapshotRoute(bundle.Routes[routeID]))
	}
	return routes
}

func (bundle *ConfigBundle) snapshotAllSettings() *configpb.Settings {
	settings := new(configpb.Settings)
	settingsIDs := slices.Sorted(maps.Keys(bundle.Settings))
	for _, settingsID := range settingsIDs {
		proto.Merge(settings, bundle.snapshotSettings(bundle.Settings[settingsID]))
	}

	// add server certificates
	keyPairIDs := slices.Sorted(maps.Keys(bundle.KeyPairs))
	for _, keyPairID := range keyPairIDs {
		cert, ok := bundle.snapshotKeyPair(bundle.KeyPairs[keyPairID])
		if !ok {
			continue
		}
		settings.Certificates = append(settings.Certificates, cert)
	}

	return settings
}

func (bundle *ConfigBundle) snapshotKeyPair(src *configpb.KeyPair) (dst *configpb.Settings_Certificate, ok bool) {
	cert, err := tls.X509KeyPair(src.GetCertificate(), src.GetKey())
	if err != nil {
		return nil, false
	}

	if !slices.Contains(cert.Leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return nil, false
	}

	id := src.GetId()
	if id == "" {
		id = fmt.Sprintf("key-pair-%d-%d", xxh3.Hash(src.Certificate), xxh3.Hash(src.Key))
	}

	return &configpb.Settings_Certificate{
		Id:        id,
		CertBytes: src.GetCertificate(),
		KeyBytes:  src.GetKey(),
	}, true
}

func (bundle *ConfigBundle) snapshotPolicy(src *configpb.Policy) *configpb.Policy {
	dst := proto.CloneOf(src)

	// clear computed properties
	dst.AssignedRoutes = nil
	dst.CreatedAt = nil
	dst.EnforcedRoutes = nil
	dst.ModifiedAt = nil
	dst.NamespaceName = nil

	dst.Rego = snapshotRego(src.GetId(), dst.GetSourcePpl(), dst.Rego)

	return dst
}

// missingPolicy refuses every request, because nobody knows what the policy that
// the route refers to would have refused.
func (bundle *ConfigBundle) missingPolicy(route *configpb.Route, policyID string) *configpb.Policy {
	source := "deny: {or: [{accept: true}]}"
	if bundle.usesCEL(route) {
		source = `deny: "true"`
	}
	return &configpb.Policy{
		Id:          &policyID,
		Name:        new("missing policy " + policyID),
		SourcePpl:   &source,
		Explanation: new("This route refers to a policy that does not exist."),
	}
}

// usesCEL reports whether the policies of a route that exist are CEL.
func (bundle *ConfigBundle) usesCEL(route *configpb.Route) bool {
	sources := []string{config.TunnelPolicySource(route.GetUpstreamTunnel())}
	for _, p := range route.GetPolicies() {
		sources = append(sources, p.GetSourcePpl())
	}
	for _, id := range referencedPolicies(route) {
		sources = append(sources, bundle.Policies[id].GetSourcePpl())
	}
	return slices.ContainsFunc(sources, func(source string) bool {
		p, err := parser.ParseYAML(strings.NewReader(source))
		return err == nil && p.HasCEL()
	})
}

// snapshotRego returns the scripts for older proxies, which run them and do not
// read the source. A generated script is always replaced by the one for the
// source, because it could be left over from an earlier source. Custom Rego is
// kept, so that it is refused instead of dropped.
func snapshotRego(policyID, source string, scripts []string) []string {
	var generated, custom []string
	for _, s := range scripts {
		if strings.TrimSpace(s) == "" {
			continue
		} else if source != "" && config.IsGeneratedRego(s) {
			generated = append(generated, s)
		} else {
			custom = append(custom, s)
		}
	}
	if source == "" {
		return custom
	}
	script, err := scriptFor(source, generated)
	if err != nil {
		log.Error().
			Err(err).
			Str("policy-id", policyID).
			Msg("databroker/config-bundle-snapshot: invalid ppl in policy")
		script = policy.DenyScript
	}
	return append(custom, script)
}

// scriptFor returns the script for the source, or one that denies if there is
// none. Only the product that sent a script can generate it for some criteria.
func scriptFor(source string, generated []string) (string, error) {
	ppl, err := parser.ParseYAML(strings.NewReader(source))
	if err != nil {
		return "", err
	}
	if ppl.HasCEL() {
		return policy.DenyScript, nil
	}
	if policy.CanGenerateRego(ppl) {
		return policy.GenerateRegoFromPolicy(ppl)
	}
	compiler, err := pplCompiler()
	if err != nil {
		return "", err
	}
	if _, err := compiler.Compile(engine.Source{Name: "policy", Policy: ppl}); err != nil {
		return "", err
	}
	if len(generated) == 1 {
		return generated[0], nil
	}
	return policy.DenyScript, nil
}

var pplCompiler = sync.OnceValues(func() (*engine.Compiler, error) { return engine.NewCompiler() })

func (bundle *ConfigBundle) snapshotRoute(src *configpb.Route) *configpb.Route {
	dst := proto.CloneOf(src)

	// clear computed properties
	dst.AssignedPolicies = nil
	dst.CreatedAt = nil
	dst.EnforcedPolicies = nil
	dst.ModifiedAt = nil
	dst.NamespaceName = nil

	// populate key pair references
	if keyPairID := dst.KubernetesServiceAccountTokenKeyPairId; keyPairID != nil {
		keyPair, ok := bundle.KeyPairs[*keyPairID]
		if ok {
			dst.KubernetesServiceAccountToken = string(keyPair.Key)
		} else {
			log.Error().
				Str("route-id", dst.GetId()).
				Str("key-pair-id", *keyPairID).
				Msg("databroker/config-bundle-snapshot: kubernetes service account token key pair not found for route")
		}
		dst.KubernetesServiceAccountTokenKeyPairId = nil
	}
	if keyPairID := dst.TlsClientKeyPairId; keyPairID != nil {
		keyPair, ok := bundle.KeyPairs[*keyPairID]
		if ok {
			dst.TlsClientCert = string(keyPair.GetCertificate())
			dst.TlsClientKey = string(keyPair.GetKey())
		} else {
			log.Error().
				Str("route-id", dst.GetId()).
				Str("key-pair-id", *keyPairID).
				Msg("databroker/config-bundle-snapshot: tls client key pair not found for route")
		}
		dst.TlsClientKeyPairId = nil
	}
	if keyPairID := dst.TlsCustomCaKeyPairId; keyPairID != nil {
		keyPair, ok := bundle.KeyPairs[*keyPairID]
		if ok {
			dst.TlsCustomCa = string(keyPair.GetCertificate())
		} else {
			log.Error().
				Str("route-id", dst.GetId()).
				Str("key-pair-id", *keyPairID).
				Msg("databroker/config-bundle-snapshot: tls custom ca key pair not found for route")
		}
		dst.TlsCustomCaKeyPairId = nil
	}
	if keyPairID := dst.TlsDownstreamClientCaKeyPairId; keyPairID != nil {
		keyPair, ok := bundle.KeyPairs[*keyPairID]
		if ok {
			dst.TlsDownstreamClientCa = string(keyPair.GetCertificate())
		} else {
			log.Error().
				Str("route-id", dst.GetId()).
				Str("key-pair-id", *keyPairID).
				Msg("databroker/config-bundle-snapshot: tls downstream client ca key pair not found for route")
		}
		dst.TlsDownstreamClientCaKeyPairId = nil
	}

	for i, policy := range dst.Policies {
		dst.Policies[i] = bundle.snapshotPolicy(policy)
	}

	// populate policy references
	for _, policyID := range dst.GetPolicyIds() {
		if policyID == "" {
			continue
		}
		policy, ok := bundle.Policies[policyID]
		if ok {
			dst.Policies = append(dst.Policies, bundle.snapshotPolicy(policy))
		} else {
			log.Error().
				Str("route-id", dst.GetId()).
				Str("policy-id", policyID).
				Msg("databroker/config-bundle-snapshot: policy not found for route")
			dst.Policies = append(dst.Policies, bundle.snapshotPolicy(bundle.missingPolicy(src, policyID)))
		}
	}
	dst.PolicyIds = nil

	if tunnel := dst.UpstreamTunnel; tunnel != nil {
		tunnel.SshPolicyRego = snapshotRego(dst.GetId(), config.TunnelPolicySource(tunnel), tunnel.SshPolicyRego)
		if policyID := dst.UpstreamTunnel.GetSshPolicyId(); policyID != "" {
			policy, ok := bundle.Policies[policyID]
			if !ok {
				log.Error().
					Str("route-id", dst.GetId()).
					Str("policy-id", policyID).
					Msg("databroker/config-bundle-snapshot: upstream tunnel ssh policy not found for route")
				policy = bundle.missingPolicy(src, policyID)
			}
			policy = bundle.snapshotPolicy(policy)
			dst.UpstreamTunnel.SshPolicyRego = policy.Rego
			config.SetTunnelPolicySource(dst.UpstreamTunnel, policy.GetSourcePpl())
		}
		dst.UpstreamTunnel.SshPolicyId = nil
	}

	return dst
}

func (bundle *ConfigBundle) snapshotSettings(src *configpb.Settings) *configpb.Settings {
	dst := proto.CloneOf(src)

	// clear computed properties
	dst.CreatedAt = nil
	dst.ModifiedAt = nil

	// populate key pair references
	if keyPairID := dst.AutocertCaKeyPairId; keyPairID != nil {
		keyPair, ok := bundle.KeyPairs[*keyPairID]
		if ok {
			dst.AutocertCa = new(string(keyPair.Certificate))
		} else {
			log.Error().
				Str("settings-id", dst.GetId()).
				Str("key-pair-id", *keyPairID).
				Msg("databroker/config-bundle-snapshot: autocert ca key pair not found for settings")
		}
		dst.AutocertCaKeyPairId = nil
	}
	if keyPairID := dst.AutocertTrustedCaKeyPairId; keyPairID != nil {
		keyPair, ok := bundle.KeyPairs[*keyPairID]
		if ok {
			dst.AutocertTrustedCa = new(string(keyPair.Certificate))
		} else {
			log.Error().
				Str("settings-id", dst.GetId()).
				Str("key-pair-id", *keyPairID).
				Msg("databroker/config-bundle-snapshot: autocert trusted ca key pair not found for settings")
		}
		dst.AutocertTrustedCaKeyPairId = nil
	}
	if keyPairID := dst.CertificateAuthorityKeyPairId; keyPairID != nil {
		keyPair, ok := bundle.KeyPairs[*keyPairID]
		if ok {
			dst.CertificateAuthority = new(string(keyPair.Certificate))
		} else {
			log.Error().
				Str("settings-id", dst.GetId()).
				Str("key-pair-id", *keyPairID).
				Msg("databroker/config-bundle-snapshot: certificate authority key pair not found for settings")
		}
		dst.CertificateAuthorityKeyPairId = nil
	}
	for _, keyPairID := range dst.CertificateKeyPairIds {
		keyPair, ok := bundle.KeyPairs[keyPairID]
		if ok {
			dst.Certificates = append(dst.Certificates, &configpb.Settings_Certificate{
				CertBytes: keyPair.Certificate,
				KeyBytes:  keyPair.Key,
			})
		} else {
			log.Error().
				Str("settings-id", dst.GetId()).
				Str("key-pair-id", keyPairID).
				Msg("databroker/config-bundle-snapshot: certificate key pair not found for settings")
		}
	}
	dst.CertificateKeyPairIds = nil
	if keyPairID := dst.MetricsClientCaKeyPairId; keyPairID != nil {
		keyPair, ok := bundle.KeyPairs[*keyPairID]
		if ok {
			dst.MetricsClientCa = new(string(keyPair.Certificate))
		} else {
			log.Error().
				Str("settings-id", dst.GetId()).
				Str("key-pair-id", *keyPairID).
				Msg("databroker/config-bundle-snapshot: metrics client ca key pair not found for settings")
		}
		dst.MetricsClientCaKeyPairId = nil
	}
	for _, keyPairID := range dst.SshHostKeyPairIds {
		keyPair, ok := bundle.KeyPairs[keyPairID]
		if ok {
			if dst.SshHostKeys == nil {
				dst.SshHostKeys = &configpb.Settings_StringList{}
			}
			dst.SshHostKeys.Values = append(dst.SshHostKeys.Values, string(keyPair.Certificate))
		} else {
			log.Error().
				Str("settings-id", dst.GetId()).
				Str("key-pair-id", keyPairID).
				Msg("databroker/config-bundle-snapshot: ssh host key pair not found for settings")
		}
	}
	dst.SshHostKeyPairIds = nil
	if keyPairID := dst.SshUserCaKeyPairId; keyPairID != nil {
		keyPair, ok := bundle.KeyPairs[*keyPairID]
		if ok {
			dst.SshUserCaKey = new(string(keyPair.Certificate))
		} else {
			log.Error().
				Str("settings-id", dst.GetId()).
				Str("key-pair-id", *keyPairID).
				Msg("databroker/config-bundle-snapshot: ssh user ca key pair not found for settings")
		}
		dst.SshUserCaKeyPairId = nil
	}
	return dst
}
