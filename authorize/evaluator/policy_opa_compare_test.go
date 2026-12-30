package evaluator

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

type comparison struct {
	criteria []string
	records  []proto.Message
	requests []PolicyRequest
}

func newComparison(tb testing.TB) comparison {
	tb.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(tb, err)
	der, err := x509.CreateCertificate(rand.Reader,
		&x509.Certificate{SerialNumber: big.NewInt(1), EmailAddresses: []string{"alice@example.com"}, DNSNames: []string{"alice.example.com"}},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	require.NoError(tb, err)
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	ca, err := ssh.NewSignerFromKey(key)
	require.NoError(tb, err)
	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(tb, err)
	userPublicKey, err := ssh.NewPublicKey(userKey.Public())
	require.NoError(tb, err)
	cert := &ssh.Certificate{Key: userPublicKey, CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	require.NoError(tb, cert.SignCert(rand.Reader, ca))
	authorizedKey := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

	list := func(vs ...any) *structpb.ListValue {
		l, err := structpb.NewList(vs)
		require.NoError(tb, err)
		return l
	}
	directoryUser := func(id string, fields map[string]any) proto.Message {
		return &databroker.Record{Type: directory.UserRecordType, Id: id, Data: protoutil.NewAny(protoutil.ToStruct(fields).GetStructValue())}
	}
	credential := func(typeID, id string) []*session.Session_DeviceCredential {
		return []*session.Session_DeviceCredential{{TypeId: typeID, Credential: &session.Session_DeviceCredential_Id{Id: id}}}
	}

	c := comparison{
		// http_method and http_path are compared separately
		criteria: []string{
			`accept: true`, `reject: true`, `authenticated_user: true`, `invalid_client_certificate: true`, `cors_preflight: true`,
			`user: u`, `user: {not: u}`, `user: {in: [u, n]}`, `user: {not_in: [u]}`, `user: {starts_with: g, ends_with: t}`,
			`email: alice@example.com`, `email: {not: alice@example.com}`, `email: {contains: "@"}`, `email: {not_in: [alice@example.com]}`,
			`domain: example.com`, `domain: {not: example.com}`, `domain: {in: [other.com, example.com]}`,
			`groups: g1`, `groups: {has: g2}`, `groups: {is: g1}`, `groups: {exclude: g2}`,
			`claim/groups: admin`, `claim/groups: {is: admin}`, `claim/groups: {exclude: staff}`, `claim/team: x`, `claim/num: 1`, `claim/none: x`, `claim/none: {exclude: x}`,
			`device: {approved: true}`, `device: {approved: false}`, `device: {is: c}`, `device: {type: any}`, `device: {type: other, approved: true}`, `device: {}`,
			`source_ip: 10.0.0.0/8`, `source_ip: [203.0.113.9, "2001:db8::/32"]`,
			`mcp_tool: query`, `mcp_tool: {not_in: [query]}`, `mcp_tool: {starts_with: q}`,
			`ssh_username: alice`, `ssh_username: {in: [bob, root]}`, `ssh_username_matches_email: true`, `ssh_username_matches_claim: allowed`, `ssh_access_request_approved: true`,
			fmt.Sprintf(`ssh_publickey: %q`, authorizedKey(userPublicKey)), fmt.Sprintf(`ssh_ca: %q`, authorizedKey(ca.PublicKey())),
			fmt.Sprintf(`client_certificate: {fingerprint: "%x"}`, sha256.Sum256(der)), `client_certificate: {san_email: alice@example.com}`, `client_certificate: {san_dns: {ends_with: .example.com}}`, `client_certificate: {san_dns: {not: alice.example.com}}`,
		},
		records: []proto.Message{
			&user.User{Id: "u", Email: "alice@example.com", Claims: map[string]*structpb.ListValue{"team": list("x"), "groups": list("user-level")}},
			&user.User{Id: "n", Email: "not-an-address"},
			directoryUser("u", map[string]any{"email": "alice@example.com", "group_ids": []any{"g1", "g2"}}),
			directoryUser("one", map[string]any{"email": "one@other.com", "group_ids": []any{"g1"}}),
			directoryUser("n", map[string]any{"display_name": "no groups"}),
			&device.Credential{Id: "c", EnrollmentId: "e"}, &device.Enrollment{Id: "e", ApprovedBy: "admin"},
			&device.Credential{Id: "c2", EnrollmentId: "e2"}, &device.Enrollment{Id: "e2"},
			&session.Session{Id: "s", UserId: "u", DeviceCredentials: credential("any", "c"), Claims: map[string]*structpb.ListValue{"groups": list("admin", "staff"), "num": list(1.0), "allowed": list("alice")}},
			&session.Session{Id: "unapproved", UserId: "u", DeviceCredentials: credential("any", "c2")},
			&session.Session{Id: "one", UserId: "one"},
			&session.Session{Id: "n", UserId: "n"},
			&session.Session{Id: "ghost", UserId: "ghost"},
			&session.Session{Id: "impersonating", UserId: "n", ImpersonateSessionId: proto.String("s")},
			&user.ServiceAccount{Id: "sa", UserId: "u"},
		},
	}
	kinds := []PolicyRequest{
		{IsValidClientCertificate: true, HTTP: RequestHTTP{Method: "GET", Path: "/", IP: "10.1.2.3"}},
		{HTTP: RequestHTTP{Method: "POST", Path: "/deploy", IP: "203.0.113.9", ClientCertificate: ClientCertificateInfo{Presented: true, Leaf: leaf}}},
		{IsValidClientCertificate: true, HTTP: RequestHTTP{Method: "OPTIONS", IP: "2001:db8::1", Headers: map[string]string{"Origin": "https://x", "Access-Control-Request-Method": "GET"}}},
		{IsValidClientCertificate: true, HTTP: RequestHTTP{IP: "10.1.2.3"}, MCP: RequestMCP{Method: "tools/call", ToolCall: &RequestMCPToolCall{Name: "query"}}},
		{IsValidClientCertificate: true, HTTP: RequestHTTP{IP: "10.1.2.3"}, MCP: RequestMCP{Method: "tools/list"}},
		{IsValidClientCertificate: true, SSH: RequestSSH{Username: "alice", PublicKey: userPublicKey.Marshal()}},
		{IsValidClientCertificate: true, SSH: RequestSSH{Username: "bob", PublicKey: cert.Marshal(), AccessRequestApproved: true}},
	}
	for _, id := range []string{"", "s", "unapproved", "one", "n", "ghost", "impersonating", "sa", "deleted"} {
		for _, r := range kinds {
			r.Session.ID = id
			c.requests = append(c.requests, r)
		}
	}
	return c
}

func (c comparison) randomPolicy(r *mrand.Rand) string {
	var b strings.Builder
	for range 1 + r.IntN(3) {
		fmt.Fprintf(&b, "- %s:\n", []string{"allow", "allow", "deny"}[r.IntN(3)])
		operators := []string{"and", "or", "not", "nor"}
		r.Shuffle(4, func(i, j int) { operators[i], operators[j] = operators[j], operators[i] })
		for _, op := range operators[:1+r.IntN(2)] {
			var cs []string
			for range 1 + r.IntN(3) {
				cs = append(cs, "{"+c.criteria[r.IntN(len(c.criteria))]+"}")
			}
			fmt.Fprintf(&b, "    %s: [%s]\n", op, strings.Join(cs, ", "))
		}
	}
	return b.String()
}

func opaPolicy(tb testing.TB, source string) *config.Policy {
	tb.Helper()
	script, err := policy.GenerateRegoFromReader(strings.NewReader(source))
	require.NoError(tb, err)
	return &config.Policy{SubPolicies: []config.SubPolicy{{ID: "p", SourcePPL: source, Rego: []string{script}}}}
}

func renderResponse(res *PolicyResponse, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	var b strings.Builder
	for _, r := range []RuleResult{res.Allow, res.Deny} {
		reasons := r.Reasons.Strings()
		sort.Strings(reasons)
		data, _ := json.Marshal(r.AdditionalData)
		fmt.Fprintf(&b, "%v %v %s ", r.Value, reasons, data)
	}
	return b.String()
}

// Every open source criterion gives the same decision, reasons and device data
// with OPA and with the engine, by itself and in random policies.
func TestCompareWithOPA(t *testing.T) {
	t.Parallel()

	c := newComparison(t)
	var sources []string
	for _, criterion := range c.criteria {
		for _, action := range []string{"allow", "deny"} {
			for _, op := range []string{"and", "or", "not", "nor"} {
				sources = append(sources, fmt.Sprintf("%s: {%s: [{%s}]}", action, op, criterion))
			}
		}
	}
	r := mrand.New(mrand.NewPCG(20261230, 1))
	for range 400 {
		sources = append(sources, c.randomPolicy(r))
	}

	const shards = 8
	for shard := range shards {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			t.Parallel()
			ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier(c.records...))
			now := time.Now()
			for i := shard; i < len(sources); i += shards {
				p := opaPolicy(t, sources[i])
				opa, err := NewOPAPolicyEvaluator(ctx, store.New(), p, false)
				require.NoError(t, err)
				engine, err := NewPolicyEvaluator(ctx, store.New(), p, false)
				require.NoError(t, err, sources[i])
				for _, req := range c.requests {
					assert.Equal(t, renderResponse(opa.EvaluateAt(ctx, &req, now)), renderResponse(engine.EvaluateAt(ctx, &req, now)), "%s\n%+v", sources[i], req)
				}
			}
		})
	}
}

// Both engines accept and reject the same values of an unexpected type.
func TestCompareTypes(t *testing.T) {
	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier(
		&session.Session{Id: "s1", UserId: "u1"},
		&user.User{Id: "u1", Email: "alice@example.com"},
	))

	for _, src := range []string{
		`allow: {and: [{user: 12345}]}`,
		`allow: {and: [{user: {not: 12345}}]}`,
		`allow: {and: [{domain: {not: 12345}}]}`,
		`allow: {and: [{user: {in: ["u1", 12345]}}]}`,
		`allow: {and: [{user: {in: []}}]}`,
		`allow: {and: [{user: {not_in: []}}]}`,
		`allow: {and: [{email: {in: [12345]}}]}`,
		`allow: {and: [{http_method: 12345}]}`,
		`allow: {and: [{http_method: {in: [12345]}}]}`,
		`allow: {and: [{source_ip: []}]}`,
		`allow: {and: [{ssh_publickey: []}]}`,
		`allow: {and: [{device: {approved: "maybe"}}]}`,
	} {
		t.Run(src, func(t *testing.T) {
			p := opaPolicy(t, src)
			opaEval, opaErr := NewOPAPolicyEvaluator(ctx, store.New(), p, false)
			engEval, engErr := NewPolicyEvaluator(ctx, store.New(), p, false)
			require.Equal(t, opaErr == nil, engErr == nil, "%v\n%v", opaErr, engErr)
			if opaErr == nil {
				req := &PolicyRequest{Session: RequestSession{ID: "s1"}, HTTP: RequestHTTP{Method: "GET", IP: "10.1.2.3"}}
				oRes, oEvalErr := opaEval.Evaluate(ctx, req)
				eRes, eEvalErr := engEval.Evaluate(ctx, req)
				assert.Equal(t, renderResponse(oRes, oEvalErr), renderResponse(eRes, eEvalErr))
			}
		})
	}
}

var benchmarkPolicies = []struct{ name, ppl, cel string }{
	{"domain", `allow: {and: [{domain: example.com}]}`, `allow: user.domain == "example.com"`},
	{"team", "allow: {and: [{groups: g1}, {source_ip: 10.0.0.0/8}]}\ndeny: {not: [{device: {approved: true}}]}", "allow: '\"g1\" in user.groups.ids && source.ip.inCIDR(\"10.0.0.0/8\")'\ndeny: '!device.approved'"},
}

func benchmarkEngines(b *testing.B, run func(b *testing.B, create func() (policyRunner, error))) {
	b.Helper()
	for _, p := range benchmarkPolicies {
		ctx := context.Background()
		ppl, cel := opaPolicy(b, p.ppl), &config.Policy{SubPolicies: []config.SubPolicy{{SourcePPL: p.cel}}}
		factory, err := NewPolicyEvaluatorFactory(nil, false)
		require.NoError(b, err)
		b.Run(p.name+"/opa", func(b *testing.B) {
			run(b, func() (policyRunner, error) { return NewOPAPolicyEvaluator(ctx, store.New(), ppl, false) })
		})
		b.Run(p.name+"/ppl", func(b *testing.B) {
			run(b, func() (policyRunner, error) { return factory(store.New(), ppl) })
		})
		b.Run(p.name+"/cel", func(b *testing.B) {
			run(b, func() (policyRunner, error) { return factory(store.New(), cel) })
		})
	}
}

type policyRunner interface {
	Evaluate(ctx context.Context, req *PolicyRequest) (*PolicyResponse, error)
}

// Every rule of every route is different, so that nothing is compiled once and shared.
func BenchmarkPolicyLoad(b *testing.B) {
	const routes = 1000
	load := func(b *testing.B, source func(i int) string, start func() func(*config.Policy) (policyRunner, error)) {
		b.Helper()
		policies := make([]*config.Policy, routes)
		for i := range policies {
			policies[i] = &config.Policy{SubPolicies: []config.SubPolicy{{SourcePPL: source(i)}}}
			if ppl, err := parser.ParseYAML(strings.NewReader(source(i))); err == nil && !ppl.HasCEL() {
				policies[i] = opaPolicy(b, source(i))
			}
		}
		heap := func() float64 {
			var m runtime.MemStats
			runtime.GC()
			runtime.GC()
			runtime.ReadMemStats(&m)
			return float64(m.HeapAlloc)
		}
		before := heap()
		var loaded []policyRunner
		for b.Loop() {
			loaded = loaded[:0]
			create := start()
			for _, p := range policies {
				e, err := create(p)
				require.NoError(b, err)
				loaded = append(loaded, e)
			}
		}
		b.ReportMetric((heap()-before)/1e6, "MB-held")
		runtime.KeepAlive(loaded)
		runtime.KeepAlive(policies)
	}
	ppl := func(i int) string {
		return fmt.Sprintf("allow: {and: [{groups: g%d}, {source_ip: 10.0.0.0/8}]}\ndeny: {or: [{email: u%d@example.com}]}", i, i)
	}
	cel := func(i int) string {
		return fmt.Sprintf("allow: '\"g%d\" in user.groups.ids && source.ip.inCIDR(\"10.0.0.0/8\")'\ndeny: user.email == \"u%d@example.com\"", i, i)
	}
	ctx := b.Context()
	b.Run("opa", func(b *testing.B) {
		load(b, ppl, func() func(*config.Policy) (policyRunner, error) {
			return func(p *config.Policy) (policyRunner, error) { return NewOPAPolicyEvaluator(ctx, store.New(), p, false) }
		})
	})
	for name, source := range map[string]func(int) string{"ppl": ppl, "cel": cel} {
		b.Run(name, func(b *testing.B) {
			load(b, source, func() func(*config.Policy) (policyRunner, error) {
				create, err := NewPolicyEvaluatorFactory(nil, false)
				require.NoError(b, err)
				return func(p *config.Policy) (policyRunner, error) { return create(store.New(), p) }
			})
		})
	}
}

func BenchmarkPolicyEvaluate(b *testing.B) {
	c := newComparison(b)
	ctx := storage.WithQuerier(b.Context(), storage.NewStaticQuerier(c.records...))
	req := &PolicyRequest{IsValidClientCertificate: true, HTTP: RequestHTTP{Method: "GET", IP: "10.1.2.3"}, Session: RequestSession{ID: "s"}}
	benchmarkEngines(b, func(b *testing.B, create func() (policyRunner, error)) {
		e, err := create()
		require.NoError(b, err)
		res, err := e.Evaluate(ctx, req)
		require.NoError(b, err)
		require.True(b, res.Allow.Value && !res.Deny.Value)
		b.ReportAllocs()
		for b.Loop() {
			_, _ = e.Evaluate(ctx, req)
		}
	})
}
