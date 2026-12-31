package authorize

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	nooptrace "go.opentelemetry.io/otel/trace/noop"
	gossh "golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	extensions_ssh "github.com/pomerium/envoy-custom/api/extensions/filters/network/ssh"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/databrokerutil/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/ssh"
	"github.com/pomerium/pomerium/pkg/ssh/api"
)

type recordsClient struct {
	databroker.DataBrokerServiceClient
	records map[string]proto.Message
}

func (c recordsClient) Get(_ context.Context, req *databroker.GetRequest, _ ...grpc.CallOption) (*databroker.GetResponse, error) {
	if msg, ok := c.records[req.GetId()]; ok && protoutil.GetTypeURL(msg) == req.GetType() {
		return &databroker.GetResponse{Record: &databroker.Record{Type: req.GetType(), Id: req.GetId(), Data: protoutil.NewAny(msg)}}, nil
	}
	return nil, status.Error(codes.NotFound, "not found")
}

type authorizeWithRecords struct {
	*Authorize
	client recordsClient
}

func (a authorizeWithRecords) GetDataBrokerServiceClient() databroker.DataBrokerServiceClient {
	return a.client
}

func offerSSHKey(t *testing.T, key *extensions_ssh.PublicKeyMethodRequest, records map[string]proto.Message, policies ...string) ssh.AuthMethodResponse {
	t.Helper()
	opts := config.NewDefaultOptions()
	opts.AuthenticateURLString = "https://auth.example.com"
	opts.DataBroker.ServiceURL = "https://databroker.example.com"
	opts.SharedKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	opts.CookieSecret = opts.SharedKey
	route := config.Policy{From: "ssh://host.example.com", To: config.WeightedURLs{{URL: url.URL{Scheme: "ssh", Host: "upstream:22"}}}}
	for _, source := range policies {
		route.SubPolicies = append(route.SubPolicies, config.SubPolicy{SourcePPL: source})
	}
	opts.Routes = []config.Policy{route}
	a, err := New(t.Context(), config.New(opts))
	require.NoError(t, err)
	state := *a.state.Load()
	state.dataBrokerClient = testutil.NewTestDatabroker(t)
	for id, msg := range records {
		_, err := state.dataBrokerClient.Put(t.Context(), &databroker.PutRequest{Records: []*databroker.Record{
			{Type: protoutil.GetTypeURL(msg), Id: id, Data: protoutil.NewAny(msg)},
		}})
		require.NoError(t, err)
	}
	a.state.Store(&state)
	auth := ssh.NewAuth(authorizeWithRecords{a, recordsClient{records: records}}, &a.currentConfig, nooptrace.NewTracerProvider(), nil, nil)
	req, err := api.NewUserRequest("demo", "host.example.com")
	require.NoError(t, err)
	res, err := auth.HandlePublicKeyMethodRequest(t.Context(), ssh.StreamInfo{SourceAddress: "10.0.0.1"}, &extensions_ssh.AuthContext{}, req, key)
	require.NoError(t, err)
	return res
}

func newSSHKey(t *testing.T) (*extensions_ssh.PublicKeyMethodRequest, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := gossh.NewPublicKey(pub)
	require.NoError(t, err)
	sum := sha256.Sum256(key.Marshal())
	return &extensions_ssh.PublicKeyMethodRequest{
		PublicKey: key.Marshal(), PublicKeyAlg: key.Type(), PublicKeyFingerprintSha256: sum[:],
	}, strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key)))
}

func signedInWith(key *extensions_ssh.PublicKeyMethodRequest) map[string]proto.Message {
	expires := timestamppb.New(time.Now().Add(time.Hour))
	return map[string]proto.Message{
		"s": &session.Session{Id: "s", UserId: "u", ExpiresAt: expires},
		"u": &user.User{Id: "u", Email: "alice@example.com"},
		"sshkey-SHA256:" + base64.RawStdEncoding.EncodeToString(key.GetPublicKeyFingerprintSha256()): &session.SessionBinding{
			Protocol: session.ProtocolSSH, SessionId: "s", UserId: "u", ExpiresAt: expires,
		},
	}
}

// Each user offers a key before they sign in. A rule about another user's key
// must not reject it.
func TestSSHKeysInSeveralRules(t *testing.T) {
	t.Parallel()

	aliceKey, alice := newSSHKey(t)
	bobKey, bob := newSSHKey(t)
	otherKey, _ := newSSHKey(t)
	offer := func(key *extensions_ssh.PublicKeyMethodRequest, policies ...string) bool {
		return offerSSHKey(t, key, nil, policies...).AllowMethod
	}

	forAlice := `allow: user.email == "alice@example.com" && ssh.public_key == "` + alice + `"`
	forBob := `allow: user.email == "bob@example.com" && ssh.public_key == "` + bob + `"`
	anyKey := `allow: user.email == "bob@example.com"`

	assert.True(t, offer(aliceKey, forAlice, forBob))
	assert.True(t, offer(bobKey, forAlice, forBob))
	assert.True(t, offer(bobKey, "- "+forAlice+"\n- "+forBob))
	assert.True(t, offer(otherKey, forAlice, anyKey))
	assert.False(t, offer(otherKey, forAlice, forBob), "no rule accepts this key")
}

func TestSSHKeyFailsTwoConditions(t *testing.T) {
	t.Parallel()

	key, _ := newSSHKey(t)
	_, ca := newSSHKey(t)
	res := offerSSHKey(t, key, nil, `allow: user.authenticated && ssh.public_key.startsWith("ecdsa") && ssh.signedBy("`+ca+`")`)
	assert.False(t, res.AllowMethod)
	assert.Equal(t, ssh.MethodPublicKey, res.NextRequiredAuthMethod, "the client can try its next key")
}

// The directory has no record of the user, so their groups are not known.
func TestSSHApprovalInOneRule(t *testing.T) {
	t.Parallel()

	key, _ := newSSHKey(t)
	records := signedInWith(key)
	for source, want := range map[string]extensions_ssh.AccessRequestState{
		`allow: '"admins" in user.groups.ids || ssh.access_approved'`:                                                            extensions_ssh.AccessRequestState_Pending,
		"- allow: '\"admins\" in user.groups.ids'\n- allow: ssh.access_approved":                                                 extensions_ssh.AccessRequestState_Pending,
		"- allow: user.authenticated\n- deny: '\"contractors\" in user.groups.ids && !ssh.access_approved'":                      extensions_ssh.AccessRequestState_Pending,
		"- allow: {and: [{authenticated_user: true}]}\n- deny: {not: [{ssh_access_request_approved: true}]}":                     extensions_ssh.AccessRequestState_Pending,
		"- allow: user.authenticated\n- deny: '!ssh.access_approved'\n- deny: '\"contractors\" in user.groups.ids'":              0,
		"- allow: user.authenticated\n- deny: 'ssh.access_approved ? true : false'":                                              extensions_ssh.AccessRequestState_Pending,
		"- allow: user.authenticated\n- deny: '{\"a\": \"contractors\" in user.groups.ids, \"b\": !ssh.access_approved}[\"b\"]'": extensions_ssh.AccessRequestState_Pending,
		"- allow: user.authenticated\n- deny: ssh.access_approved":                                                               extensions_ssh.AccessRequestState_Pending,
	} {
		res := offerSSHKey(t, key, records, source)
		assert.Equal(t, want, res.ContextUpdates.GetAccessRequestState(), source)
		assert.Equal(t, want != 0, res.AllowMethod, source)
	}
}

// The rules of several policies give the same answer as one policy with all of them.
func TestSSHRulesInSeveralPolicies(t *testing.T) {
	aliceKey, alicePub := newSSHKey(t)
	otherKey, _ := newSSHKey(t)
	records := signedInWith(aliceKey)
	const boss, admin = `allow: user.email == "boss@example.com" || ssh.access_approved`, `allow: user.email == "admin@example.com"`
	const bossPPL, adminPPL = `allow: {or: [{email: boss@example.com}, {ssh_access_request_approved: true}]}`, `allow: {and: [{authenticated_user: true}, {ssh_access_request_approved: true}]}`
	for _, policies := range [][]string{{"- " + boss + "\n- " + admin}, {boss, admin}, {admin, boss}, {adminPPL}, {adminPPL, adminPPL}} {
		res := offerSSHKey(t, aliceKey, records, policies...)
		assert.Equal(t, extensions_ssh.AccessRequestState_Pending, res.ContextUpdates.GetAccessRequestState(), policies)
	}
	assert.False(t, offerSSHKey(t, aliceKey, records, bossPPL).AllowMethod, "PPL asks only if approval is all that is missing")

	alice := `allow: user.email == "alice@example.com" && ssh.public_key == "` + alicePub + `"`
	const bob = `allow: user.email == "bob@example.com"`
	for _, policies := range [][]string{{"- " + alice + "\n- " + bob}, {alice, bob}, {bob, alice}} {
		res := offerSSHKey(t, otherKey, nil, policies...)
		assert.True(t, res.AllowMethod, policies)
		assert.Equal(t, ssh.MethodKeyboardInteractive, res.NextRequiredAuthMethod, policies)
	}
}

// SSH has no way to register a device, so a rule that needs one refuses.
func TestSSHDeviceRule(t *testing.T) {
	t.Parallel()

	key, _ := newSSHKey(t)
	records := signedInWith(key)
	for _, rule := range []string{"allow: device.registered", "- allow: user.authenticated\n- deny: device.id == \"stolen\""} {
		assert.False(t, offerSSHKey(t, key, records, rule).AllowMethod, rule)
	}
}
