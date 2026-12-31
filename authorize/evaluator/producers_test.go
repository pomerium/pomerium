package evaluator

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/databroker"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/storage"
)

// Without a client CA, Envoy passes on a certificate that nobody has verified.
func TestCertificateWithoutCA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader,
		&x509.Certificate{SerialNumber: big.NewInt(1), EmailAddresses: []string{"admin@example.com"}},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	require.NoError(t, err)
	forgedLeafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	ppl, err := parser.ParseYAML(strings.NewReader(`allow: '"admin@example.com" in cert.emails'`))
	require.NoError(t, err)
	route := &config.Policy{
		From:   "https://admin.example.com",
		To:     config.WeightedURLs{{URL: *mustParseURL("https://to.example.com")}},
		Policy: &config.PPLPolicy{Policy: ppl},
	}

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	e, err := New(ctx, store.New(), nil,
		WithPolicies([]*config.Policy{route}),
		WithAddDefaultClientCertificateRule(true),
	)
	require.NoError(t, err)

	res, err := e.Evaluate(ctx, &Request{
		Policy: route,
		HTTP: RequestHTTP{
			Method: http.MethodGet,
			URL:    "https://admin.example.com/",
			ClientCertificate: ClientCertificateInfo{
				Presented: true,
				Leaf:      forgedLeafPEM,
			},
		},
	})
	require.NoError(t, err)
	assert.False(t, res.Allow.Value, "nothing verified the certificate")
}

// generatedRego starts like every script that a producer generated from PPL.
const generatedRego = "package pomerium.policy\n\nimport rego.v1\n\ndefault allow := [false, set()]\n\ndefault deny := [false, set()]\n\nallow := [true, {\"accept\"}]\n"

// requireDenyScript checks what a proxy from before the policy engine runs. It
// ignores the source, so every policy that has one needs the script that denies.
func requireDenyScript(t *testing.T, p *config.Policy) {
	t.Helper()
	for _, sp := range p.SubPolicies {
		if sp.SourcePPL != "" {
			require.Contains(t, sp.Rego, policy.DenyScript)
			require.NotContains(t, sp.Rego, generatedRego)
		}
	}
	if tunnel := p.UpstreamTunnel; tunnel != nil && tunnel.SSHPolicy != nil {
		require.Contains(t, tunnel.SSHPolicyRego, policy.DenyScript)
		require.NotContains(t, tunnel.SSHPolicyRego, generatedRego)
	}
}

func TestCustomRego(t *testing.T) {
	const custom, source = "package pomerium.policy\nallow := true", "allow: {and: [{accept: true}]}"
	const older = "package pomerium.policy\n\ndefault allow = [false, set()]\n\ndefault deny = [false, set()]\n"
	for name, tc := range map[string]struct {
		sub    config.SubPolicy
		custom bool
	}{
		"generated only":       {config.SubPolicy{SourcePPL: source, Rego: []string{generatedRego}}, false},
		"blank script":         {config.SubPolicy{SourcePPL: source, Rego: []string{"", generatedRego}}, false},
		"generated long ago":   {config.SubPolicy{SourcePPL: source, Rego: []string{older}}, false},
		"custom beside source": {config.SubPolicy{SourcePPL: source, Rego: []string{custom}}, true},
		"custom with defaults": {config.SubPolicy{SourcePPL: source, Rego: []string{"package pomerium.policy\nimport rego.v1\ndefault allow := false\ndefault deny := false\ndeny if { true }\n"}}, true},
		"custom only":          {config.SubPolicy{Rego: []string{custom}}, true},
		"custom and generated": {config.SubPolicy{SourcePPL: source, Rego: []string{custom, generatedRego}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewPolicyEvaluator(t.Context(), store.New(), &config.Policy{SubPolicies: []config.SubPolicy{tc.sub}}, false)
			assert.Equal(t, tc.custom, err != nil, "%v", err)
			if tc.custom {
				assert.ErrorIs(t, err, config.ErrCustomRego)
			}
		})
	}
}

// Whatever scripts a producer sends, the engine decides by the source, and a
// proxy that only runs Rego refuses the route.
func TestScriptsBesideSource(t *testing.T) {
	t.Parallel()

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier())
	opts := config.NewDefaultOptions()
	opts.DataBroker.StorageType = config.StorageInMemoryName
	opts.SharedKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
	srv := databroker.NewBackendServer(noop.NewTracerProvider())
	t.Cleanup(srv.Stop)
	srv.OnConfigChange(ctx, config.New(opts))
	stored := func(id string, msg proto.Message) {
		res, err := srv.Get(ctx, &databrokerpb.GetRequest{Type: grpcutil.GetTypeURL(msg), Id: id})
		require.NoError(t, err)
		require.NoError(t, res.GetRecord().GetData().UnmarshalTo(msg))
	}

	n := 0
	for source, allowed := range map[string]bool{
		"allow: {and: [{accept: true}]}":     true,
		"allow: 'true'":                      true,
		"allow: {and: [{day_of_week: '*'}]}": true,
		"deny: {and: [{accept: true}]}":      false,
		"deny: 'true'":                       false,
		"[{allow: 'true'}, {deny: 'true'}]":  false,
	} {
		for _, scripts := range [][]string{nil, {""}, {generatedRego}, {" ", generatedRego}, {policy.DenyScript}} {
			n++
			id := fmt.Sprintf("r%d", n)
			route := &configpb.Route{
				Id: &id, Name: &id, From: "https://" + id + ".example.com", To: []string{"https://b.example.com"},
				Policies:       []*configpb.Policy{{Id: new("inline"), SourcePpl: &source, Rego: scripts}},
				UpstreamTunnel: &configpb.UpstreamTunnel{SshPolicy: &configpb.PPLPolicy{Raw: []byte(source)}, SshPolicyRego: scripts},
			}
			_, err := srv.CreateRoute(ctx, connect.NewRequest(&configpb.CreateRouteRequest{Route: proto.CloneOf(route)}))
			require.NoError(t, err)
			_, err = srv.CreatePolicy(ctx, connect.NewRequest(&configpb.CreatePolicyRequest{
				Policy: &configpb.Policy{Id: &id, Name: &id, SourcePpl: &source, Rego: scripts},
			}))
			require.NoError(t, err)

			bundle := databroker.NewConfigBundle()
			bundle.Routes[id] = route
			savedRoute, savedPolicy := new(configpb.Route), new(configpb.Policy)
			stored(id, savedRoute)
			stored(id, savedPolicy)
			assert.Equal(t, []string{policy.DenyScript}, savedPolicy.GetRego(), "%s beside %q", source, scripts)
			for _, r := range []*configpb.Route{bundle.Snapshot("bundle").Routes[0], savedRoute} {
				p, err := config.NewPolicyFromProto(r)
				require.NoError(t, err)
				requireDenyScript(t, p)
				e, err := NewPolicyEvaluator(ctx, store.New(), p, false)
				require.NoError(t, err)
				for _, mode := range []SSHEvalMode{EvalModeDefault, EvalModeReverseTunnel} {
					res, err := e.Evaluate(ctx, &PolicyRequest{SSH: RequestSSH{EvalMode: mode}, IsValidClientCertificate: true})
					require.NoError(t, err)
					assert.Equal(t, allowed, res.Allow.Value && !res.Deny.Value, "%s beside %q", source, scripts)
				}
			}

			got, err := srv.GetPolicy(ctx, connect.NewRequest(&configpb.GetPolicyRequest{Id: id}))
			require.NoError(t, err)
			assert.Empty(t, got.Msg.GetPolicy().GetRego(), "clients do not see our scripts")
		}
	}
}
