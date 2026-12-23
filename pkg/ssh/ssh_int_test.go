package ssh_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"text/template"
	"time"

	envoy_service_ratelimit_v3 "github.com/envoyproxy/go-control-plane/envoy/service/ratelimit/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"go.uber.org/mock/gomock"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/term"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/authorize"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/internal/testenv/values"
	"github.com/pomerium/pomerium/internal/testutil/mockidp"
	"github.com/pomerium/pomerium/pkg/cmd/pomerium"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/nullable"
	"github.com/pomerium/pomerium/pkg/policy"
	"github.com/pomerium/pomerium/pkg/ssh"
	"github.com/pomerium/pomerium/pkg/ssh/ratelimit"
	"github.com/pomerium/pomerium/pkg/storage"
)

//go:generate go tool go.uber.org/mock/mockgen -package ssh_test -destination ratelimit_mock_test.go github.com/envoyproxy/go-control-plane/envoy/service/ratelimit/v3 RateLimitServiceServer

// IMPORTANT: these tests are written against a future version of this code, which has improved
// logic in several areas. These tests will check for specific sequences of auth method attempts to
// exercise different code paths for various policy configurations. The current version does not
// always generate the same sequences. In particular, it will generally accept the first public key
// it is given, then move on to keyboard-interactive, and only evaluate the public key against the
// route's policy after keyboard-interactive is done. The future version can evaluate public keys
// and negotiate retries before moving on to keyboard-interactive, as well as handle multiple
// keyboard-interactive prompts, and other things. Whether the request ultimately succeeds or fails
// should not change between versions, so the sequence assertions are disabled for now, but the
// error checks remain. There are a couple scenarios tested here that the current version cannot
// handle however, such as rejecting a public key via policy, then accepting a different one after
// a retry. If the current version would reject the request but the future version accepts it, the
// test case is skipped.
const future = true

type PublicKeyType int

const (
	Regular PublicKeyType = iota // regular non-cert ssh key
	CertKey                      // cert key
)

type IdpUserOptions struct {
	mockidp.User
	PublicKeyType PublicKeyType // The public key used when logging in as this user
}

const (
	idpUserMaxRoutes = 150
	idpUserMaxUsers  = 7
)

type RouteOptions struct {
	Name        string // without ssh:// prefix
	PPLTemplate string
	PPL         string               // skips templating; mutually exclusive with PPLTemplate
	EditPolicy  func(*config.Policy) // after setting PPL
}

type IdpUser struct {
	IdpUserOptions

	SSHKey gossh.Signer
}

type SSHTestSuiteOptions struct {
	IdpUsers []IdpUserOptions
}

type SSHTestSuite struct {
	suite.Suite
	Opts SSHTestSuiteOptions

	// These fields stay the same for the entire test suite
	SSHKeys
	template *template.Template
	idpUsers []*IdpUser

	// These fields are recreated for each test in the suite
	env                   testenv.Environment
	challengeImpl         *scenarios.CodeExtractorInteractiveChallenge
	upstream              upstreams.SSHUpstream
	clientConfigUsersSeen map[string]struct{}
}

func (s *SSHTestSuite) SetupSuite() {
	s.SSHKeys = NewSSHKeys(s.T())

	s.idpUsers = []*IdpUser{}

	for _, user := range s.Opts.IdpUsers {
		s.idpUsers = append(s.idpUsers, s.newUser(user))
	}

	s.template = template.New("ppl").
		Funcs(template.FuncMap{
			"userPublicKey": func(email string) string {
				for _, user := range s.idpUsers {
					if user.Email == email {
						return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(user.SSHKey.PublicKey())))
					}
				}
				return "<error>"
			},
			"quoteMeta": regexp.QuoteMeta,
		})
}

func (s *SSHTestSuite) toCertKey(pk gossh.Signer, principals []string) gossh.Signer {
	caSigner, err := gossh.NewSignerFromKey(s.ClientCAKey)
	s.Require().NoError(err)
	cert := &gossh.Certificate{
		CertType:        gossh.UserCert,
		Key:             pk.PublicKey(),
		ValidPrincipals: principals,
		ValidAfter:      uint64(time.Now().Add(-1 * time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(1 * time.Hour).Unix()),
	}
	err = cert.SignCert(rand.Reader, caSigner)
	s.Require().NoError(err)

	certKey, err := gossh.NewCertSigner(cert, pk)
	s.Require().NoError(err)
	return certKey
}

func (s *SSHTestSuite) newUser(opts IdpUserOptions) *IdpUser {
	sshKey := newSignerFromKey(s.T(), newSSHKey(s.T()))

	switch opts.PublicKeyType {
	case Regular:
		return &IdpUser{
			IdpUserOptions: opts,
			SSHKey:         sshKey,
		}
	case CertKey:
		return &IdpUser{
			IdpUserOptions: opts,
			SSHKey:         s.toCertKey(sshKey, []string{"shared", opts.Claims["user"].(string)}),
		}
	default:
		panic("invalid public key type")
	}
}

func (s *SSHTestSuite) SetupTest() {
	s.env = testenv.New(s.T())
	s.challengeImpl = scenarios.NewCodeExtractorChallenge(s.env.ServerCAs())

	mockidpUsers := []*mockidp.User{}
	for _, user := range s.idpUsers {
		mockidpUsers = append(mockidpUsers, &user.User)
	}

	s.env.Add(scenarios.NewIDP(mockidpUsers))
}

func (s *SSHTestSuite) TearDownTest() {
	log.Ctx(s.env.Context()).Info().Msg("==== begin test teardown ====")
	defer log.Ctx(s.env.Context()).Info().Msg("==== end test teardown ====")
	s.env.Stop()
}

type TemplateContext struct {
	ClientCAKey string
}

func (s *SSHTestSuite) getTemplateContext() TemplateContext {
	return TemplateContext{
		ClientCAKey: strings.TrimSpace(string(gossh.MarshalAuthorizedKey(newPublicKey(s.T(), s.ClientCAKey.Public())))),
	}
}

type startOptions struct {
	upstreamOpts       []upstreams.SSHUpstreamOption
	enableDirectTcpip  bool
	enableRoutesPortal bool
}

type startOption func(*startOptions)

func (o *startOptions) apply(opts ...startOption) {
	for _, op := range opts {
		op(o)
	}
}

func WithSSHUpstreamOptions(upstreamOpts ...upstreams.SSHUpstreamOption) startOption {
	return func(o *startOptions) {
		o.upstreamOpts = upstreamOpts
	}
}

func WithEnableDirectTcpip(enable bool) startOption {
	return func(o *startOptions) {
		o.enableDirectTcpip = enable
	}
}

func WithEnableRoutesPortal(enable bool) startOption {
	return func(o *startOptions) {
		o.enableRoutesPortal = enable
	}
}

type routeTestCase struct {
	testName string
	opts     RouteOptions
	testFunc func(RouteTestAPI)
	api      *routeTestAPI
}

type RouteTests struct {
	s            *SSHTestSuite
	testCases    []routeTestCase
	focusedTests map[string]struct{}
	modes        []PublicKeyType
}

func (s *SSHTestSuite) InitRouteTests(modes []PublicKeyType) *RouteTests {
	s.Require().NotEmpty(modes)
	return &RouteTests{
		s:            s,
		focusedTests: map[string]struct{}{},
		modes:        modes,
	}
}

type RouteTestAPI interface {
	RouteName() string
	RouteUserName(userPlaceholder int) string
	RouteUserEmail(userPlaceholder int) string
	StaticUserName(userPlaceholder int) string  // 0='A', 1='B', etc.
	StaticUserEmail(userPlaceholder int) string // 0='A', 1='B', etc.
}

type routeTestAPI struct {
	routeName     string
	routeUserFmt  string
	staticUserFmt string
}

func (api *routeTestAPI) RouteName() string {
	return api.routeName
}

func (api *routeTestAPI) RouteUserName(userPlaceholder int) string {
	return fmt.Sprintf(api.routeUserFmt, userPlaceholder)
}

func (api *routeTestAPI) RouteUserEmail(userPlaceholder int) string {
	return fmt.Sprintf(api.routeUserFmt, userPlaceholder) + "@example.com"
}

func (api *routeTestAPI) StaticUserName(userPlaceholder int) string {
	return fmt.Sprintf(api.staticUserFmt, userPlaceholder)
}

func (api *routeTestAPI) StaticUserEmail(userPlaceholder int) string {
	return fmt.Sprintf(api.staticUserFmt, userPlaceholder) + "@example.com"
}

type AddRouteTestOptions struct {
	editPolicyFunc func(*config.Policy)
	skipCallers    int
	focused        bool
}

type AddRouteTestOption func(*AddRouteTestOptions)

func WithEditPolicyFunc(fn func(*config.Policy)) AddRouteTestOption {
	return func(o *AddRouteTestOptions) {
		o.editPolicyFunc = fn
	}
}

func withInternalSkipCallers(n int) AddRouteTestOption {
	return func(o *AddRouteTestOptions) {
		o.skipCallers = n
	}
}

func Focused() AddRouteTestOption {
	return func(o *AddRouteTestOptions) {
		o.focused = true
	}
}

func (rt *RouteTests) FAddRouteTest(pplTemplate string, fn func(api RouteTestAPI), opts ...AddRouteTestOption) {
	rt.AddRouteTest(pplTemplate, fn, append(opts, Focused(), withInternalSkipCallers(1))...)
}

func (rt *RouteTests) AddRouteTest(pplTemplate string, fn func(api RouteTestAPI), opts ...AddRouteTestOption) {
	options := AddRouteTestOptions{}
	for _, op := range opts {
		op(&options)
	}
	rt.s.Require().NotContains(pplTemplate, "\t", "ppl template yaml must not contain tab characters")
	_, _, line, _ := runtime.Caller(1 + options.skipCallers)
	tcNamePrefix := fmt.Sprintf("route-test-%d", line)

	inverseCases := []bool{false, true}
	if pplTemplate == "" { // sub-policies only
		inverseCases = []bool{false}
	} else if options.editPolicyFunc != nil {
		// check if the editPolicyFunc would add sub-policies
		test := config.Policy{}
		options.editPolicyFunc(&test)
		if len(test.SubPolicies) > 0 {
			// skip inverse cases for routes with multiple policies
			inverseCases = []bool{false}
		}
	}
	for _, inverse := range inverseCases {
		pplTemplate := pplTemplate
		if inverse {
			tcNamePrefix += "-inverse"
			pplTemplate = invertPplTemplate(pplTemplate)
		}
		for _, mode := range rt.modes {
			rt.s.Require().LessOrEqual(len(rt.testCases), idpUserMaxRoutes, "too many route tests; increase the value of idpUserMaxRoutes")
			var routeUserFmt string
			var staticUserFmt string
			var tcNameSuffix string
			routeName := fmt.Sprintf("route%d", 1+len(rt.testCases))
			switch mode {
			case Regular:
				routeUserFmt = routeName + "-user%d"
				staticUserFmt = "user%c"
				tcNameSuffix = ""
			case CertKey:
				routeUserFmt = routeName + "-certuser%d"
				staticUserFmt = "certuser%c"
				tcNameSuffix = "-certkeys"
			default:
				panic("unimplemented mode")
			}
			template := template.New("route-tests").
				Funcs(template.FuncMap{
					"routeUserPublicKey": func(userPlaceholder int) string {
						rt.s.Require().LessOrEqual(userPlaceholder, idpUserMaxUsers)
						rt.s.Require().Greater(userPlaceholder, 0)
						targetEmail := fmt.Sprintf(routeUserFmt, userPlaceholder) + "@example.com"
						for _, user := range rt.s.idpUsers {
							if user.Email == targetEmail {
								return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(user.SSHKey.PublicKey())))
							}
						}
						return "<error>"
					},
					"routeUserName": func(userPlaceholder int) string {
						rt.s.Require().LessOrEqual(userPlaceholder, idpUserMaxUsers)
						rt.s.Require().Greater(userPlaceholder, 0)
						return fmt.Sprintf(routeUserFmt, userPlaceholder)
					},
					"staticUserName": func(userPlaceholder uint) string {
						rt.s.Require().LessOrEqual(userPlaceholder, idpUserMaxUsers)
						rt.s.Require().Greater(userPlaceholder, 0)
						return fmt.Sprintf(staticUserFmt, 'A'+userPlaceholder)
					},
					"routeUserEmail": func(userPlaceholder int) string {
						rt.s.Require().LessOrEqual(userPlaceholder, idpUserMaxUsers)
						rt.s.Require().Greater(userPlaceholder, 0)
						return fmt.Sprintf(routeUserFmt, userPlaceholder) + "@example.com"
					},
					"staticUserEmail": func(userPlaceholder uint) string {
						rt.s.Require().LessOrEqual(userPlaceholder, idpUserMaxUsers)
						rt.s.Require().Greater(userPlaceholder, 0)
						return fmt.Sprintf(staticUserFmt, 'A'+userPlaceholder) + "@example.com"
					},
				})
			var out bytes.Buffer
			tmpl, err := template.Parse(pplTemplate)
			rt.s.Require().NoError(err, "invalid template input")
			err = tmpl.Execute(&out, rt.s.getTemplateContext())
			rt.s.Require().NoError(err, "failed to execute template")
			editPolicyFunc := options.editPolicyFunc
			if editPolicyFunc != nil {
				editPolicyFunc = func(p *config.Policy) {
					options.editPolicyFunc(p)
					for i, subPolicy := range p.SubPolicies {
						p.SubPolicies[i].ID = fmt.Sprintf("%s-sub-policy-%d", tcNamePrefix, i)
						p.SubPolicies[i].Name = p.SubPolicies[i].ID
						if subPolicy.SourcePPL != "" {
							rt.s.Require().NotContains(subPolicy.SourcePPL, "\t",
								"sub-policy ppl template yaml must not contain tab characters")
							tmpl, err := template.Parse(subPolicy.SourcePPL)
							if !rt.s.NoError(err, "invalid template input") {
								continue
							}
							var out bytes.Buffer
							err = tmpl.Execute(&out, rt.s.getTemplateContext())
							if rt.s.NoError(err, "failed to execute template") {
								r, err := policy.GenerateRegoFromReader(&out)
								if !rt.s.NoError(err, "invalid ppl input") {
									continue
								}
								p.SubPolicies[i].Rego = append(p.SubPolicies[i].Rego, r)
							}
						}
					}
				}
			}
			if options.focused {
				rt.focusedTests[tcNamePrefix+tcNameSuffix] = struct{}{}
			}
			rt.testCases = append(rt.testCases, routeTestCase{
				testName: tcNamePrefix + tcNameSuffix,
				opts: RouteOptions{
					Name:       routeName,
					PPL:        out.String(),
					EditPolicy: editPolicyFunc,
				},
				testFunc: fn,
				api: &routeTestAPI{
					routeName:     routeName,
					routeUserFmt:  routeUserFmt,
					staticUserFmt: staticUserFmt,
				},
			})
		}
	}
}

var pplKeywordRegex = regexp.MustCompile(`\b(allow|deny|and|or|not|nor):`)

func invertPplTemplate(pplTemplate string) string {
	res := pplKeywordRegex.ReplaceAllStringFunc(pplTemplate, func(s string) string {
		switch s {
		case "allow:":
			return "deny:"
		case "deny:":
			return "allow:"
		case "and:":
			return "nor:"
		case "or:":
			return "not:"
		case "not:":
			return "or:"
		case "nor:":
			return "and:"
		}
		return s
	})

	if !strings.Contains(res, "allow:") {
		if !strings.HasSuffix(res, "\n") {
			res += "\n"
		}
		res += `allow:
  and:
    - accept: {}
`
	}
	return res
}

func TestInvertPplTemplate(t *testing.T) {
	tests := []struct {
		pplTemplate string
		want        string
	}{
		{
			pplTemplate: `
allow:
  and:
    - foo
`,
			want: `
deny:
  nor:
    - foo
allow:
  and:
    - accept: {}
`,
		},
		{
			pplTemplate: `
allow:
  or:
    - foo
deny:
  and:
    - bar
`,
			want: `
deny:
  not:
    - foo
allow:
  nor:
    - bar
`,
		},
		{
			pplTemplate: `
allow: { not: [and] }
deny: { nor: [or] }
`,
			want: `
deny: { or: [and] }
allow: { and: [or] }
`,
		},
	}
	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			inverted := invertPplTemplate(tt.pplTemplate)
			assert.Equal(t, tt.want, inverted)

			reverted := invertPplTemplate(inverted)
			reverted = strings.TrimSuffix(reverted, "deny:\n  nor:\n    - accept: {}\n")
			assert.Equal(t, tt.pplTemplate, reverted)
		})
	}
}

func (rt *RouteTests) Start(startOpts ...startOption) {
	rt.s.T().Helper()
	routes := []RouteOptions{}
	if len(rt.focusedTests) > 0 {
		rt.s.T().Cleanup(func() {
			if !rt.s.T().Failed() {
				rt.s.T().Error("focused tests passed")
			}
		})
		for _, tc := range rt.testCases {
			if _, ok := rt.focusedTests[tc.testName]; ok {
				routes = append(routes, tc.opts)
			}
		}
	} else {
		for _, tc := range rt.testCases {
			routes = append(routes, tc.opts)
		}
	}
	rt.s.start(routes, startOpts...)
	for _, tc := range rt.testCases {
		if len(rt.focusedTests) > 0 {
			if _, ok := rt.focusedTests[tc.testName]; !ok {
				continue
			}
		}
		rt.s.Run(tc.testName, func() {
			rt.s.T().Helper()
			tc.testFunc(tc.api)
		})
	}
}

func (s *SSHTestSuite) start(routes []RouteOptions, startOpts ...startOption) {
	opts := startOptions{
		enableDirectTcpip:  true,
		enableRoutesPortal: true,
	}
	opts.apply(startOpts...)

	s.env.Add(scenarios.SSH(scenarios.SSHConfig{
		HostKeys:           []any{s.ServerHostKey},
		UserCAKey:          s.UserCAKey,
		EnableDirectTcpip:  opts.enableDirectTcpip,
		EnableRoutesPortal: opts.enableRoutesPortal,
	}))

	// Set up routes
	userCAPublicKey := newPublicKey(s.T(), s.UserCAKey.Public())
	certChecker := gossh.CertChecker{
		IsUserAuthority: func(auth gossh.PublicKey) bool {
			return bytes.Equal(userCAPublicKey.Marshal(), auth.Marshal())
		},
	}
	s.upstream = upstreams.SSH(append([]upstreams.SSHUpstreamOption{
		upstreams.WithHostKeys(newSignerFromKey(s.T(), s.UpstreamHostKey)),
		upstreams.WithPublicKeyCallback(certChecker.Authenticate),
	}, opts.upstreamOpts...)...)
	s.upstream.SetServerConnCallback(echoShell{s.T()}.handleConnection)
	for _, route := range routes {
		r := s.upstream.Route().
			From(values.Const("ssh://" + route.Name))
		if route.PPL != "" {
			r.PPL(route.PPL)
		} else if route.PPLTemplate != "" {
			var out bytes.Buffer
			tmpl, err := s.template.Parse(route.PPLTemplate)
			s.Require().NoError(err, "invalid template input")
			err = tmpl.Execute(&out, s.getTemplateContext())
			s.Require().NoError(err, "failed to execute template")
			r.PPL(out.String())
		}
		if route.EditPolicy != nil {
			r.Policy(route.EditPolicy)
		}
	}
	s.env.AddUpstream(s.upstream)
	s.clientConfigUsersSeen = map[string]struct{}{}

	s.env.Start()
	snippets.WaitStartupComplete(s.env)
	if s.T().Failed() {
		s.FailNow("test environment failed to start")
	}
}

func (s *SSHTestSuite) lookupUser(userEmail string) *IdpUser {
	var user *IdpUser
	for _, u := range s.idpUsers {
		if u.Email == userEmail {
			user = u
			break
		}
	}
	s.Require().NotNilf(user, "test bug: no such user with email %s", userEmail)
	return user
}

type TestClientAuthCallbacks interface {
	OnAccessRequest(t *testing.T, requestID string)
}

type testClientAuthCallbacks struct {
	onAccessRequest chan<- string
}

// OnAccessRequest implements [TestClientAuthCallbacks].
func (cb *testClientAuthCallbacks) OnAccessRequest(t *testing.T, requestID string) {
	select {
	case cb.onAccessRequest <- requestID:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting to write to access request event channel")
	}
}

var _ TestClientAuthCallbacks = (*testClientAuthCallbacks)(nil)

func (s *SSHTestSuite) newClientConfigWithCallbacks(loginName string, route string, userEmail string, callbacks TestClientAuthCallbacks) *gossh.ClientConfig {
	if matched, _ := regexp.MatchString(`user[A-Z]@example.com`, userEmail); !matched {
		s.Require().NotContains(s.clientConfigUsersSeen, userEmail,
			"test bug: do not call newClientConfig with the same route-scoped user twice during the same test")
		s.clientConfigUsersSeen[userEmail] = struct{}{}
	}
	user := s.lookupUser(userEmail)
	username := loginName
	if route != "" {
		username += "@" + route
	}

	return &gossh.ClientConfig{
		User: username,
		Auth: []gossh.AuthMethod{
			gossh.PublicKeys(user.SSHKey),
			gossh.KeyboardInteractive(func(_, instruction string, _ []string, _ []bool) (answers []string, err error) {
				if strings.Contains(instruction, "https://") {
					return s.challengeImpl.Do(s.env.Context(), instruction, user.Email)
				} else if strings.Contains(instruction, "Request ID: ") {
					if callbacks != nil {
						callbacks.OnAccessRequest(s.T(), strings.TrimPrefix(instruction, "Request ID: "))
					}
					return []string{}, nil
				}
				return nil, fmt.Errorf("test bug: unexpected keyboard-interactive instruction: %s", instruction)
			}),
		},
		HostKeyCallback: gossh.FixedHostKey(newPublicKey(s.T(), s.ServerHostKey.Public())),
	}
}

func (s *SSHTestSuite) newClientConfig(loginName string, route string, userEmail string) *gossh.ClientConfig {
	return s.newClientConfigWithCallbacks(loginName, route, userEmail, nil)
}

func (s *SSHTestSuite) dialFrom127002(cc *gossh.ClientConfig) (*gossh.Client, error) {
	s.Require().Equal(runtime.GOOS, "linux") // macos only binds 127.0.0.1 on lo by default
	s.T().Helper()
	dialer := &net.Dialer{
		LocalAddr: &net.TCPAddr{
			IP:   net.ParseIP("127.0.0.2"),
			Port: 0,
		},
	}
	addr := net.JoinHostPort(s.env.Host(), fmt.Sprintf("%d", s.env.Ports().ProxySSH.Value()))
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	c, chans, reqs, err := gossh.NewClientConn(conn, addr, cc)
	if err != nil {
		return nil, err
	}
	return gossh.NewClient(c, chans, reqs), nil
}

func (s *SSHTestSuite) fetchAndUpdateStreamAccessRequest(id string, f func(*databroker.Record, *session.StreamAccessRequest)) {
	s.T().Helper()
	client := s.env.NewDataBrokerServiceClient()
	var record *databroker.GetResponse
	var err error
	for range 20 {
		record, err = client.Get(s.T().Context(), &databroker.GetRequest{
			Type: "type.googleapis.com/session.StreamAccessRequest",
			Id:   id,
		})
		if err == nil {
			break
		} else if databroker.IsNotFound(err) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		s.Require().NoError(err) // fail on any other error
	}
	s.Require().NoError(err)
	s.Require().NotNil(record.GetRecord())
	s.Require().Nil(record.GetRecord().DeletedAt)
	var msg session.StreamAccessRequest
	err = record.GetRecord().GetData().UnmarshalTo(&msg)
	s.Require().NoError(err)
	s.Require().Equal(session.StreamAccessRequest_PENDING, msg.State)
	f(record.GetRecord(), &msg)
	_, err = client.Put(s.T().Context(), &databroker.PutRequest{
		Records: []*databroker.Record{
			{
				Type: "type.googleapis.com/session.StreamAccessRequest",
				Id:   id,
				Data: marshalAny(&msg),
			},
		},
	})
	s.Require().NoError(err)
}

func expectAuthSequence(t *testing.T, cc *gossh.ClientConfig, attemptListeners []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod) (verify func()) {
	t.Helper()
	if !future {
		return func() {}
	}
	require.Nil(t, cc.AuthCallback, "test bug: do not reuse gossh.ClientConfig instances")
	cc.AuthCallback = func(ctx *gossh.ClientAuthContext) (gossh.AuthMethod, error) {
		t.Helper()
		require.NotEmptyf(t, attemptListeners, "too many auth sequence steps (context: %#v)", ctx)
		m := attemptListeners[0](ctx) // nil can be returned to use the previously configured methods
		attemptListeners = attemptListeners[1:]
		if t.Failed() {
			return nil, errors.New("(test failed)")
		}
		return m, nil
	}
	return func() {
		t.Helper()
		if !t.Failed() && len(attemptListeners) > 0 {
			t.Errorf("auth sequence completed too early, %d additional steps did not occur", len(attemptListeners))
		}
	}
}

func seqPublicKeyAcceptedThenKbdInt(t *testing.T) []func(*gossh.ClientAuthContext) gossh.AuthMethod {
	return []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod{
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			t.Helper()
			require.Equal(t, []string{"publickey"}, ctx.AllowedMethods)
			require.Empty(t, ctx.PartialSuccessMethods)
			require.Equal(t, []string{"none"}, ctx.TriedMethods)
			return nil
		},
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			t.Helper()
			require.Equal(t, []string{"keyboard-interactive"}, ctx.AllowedMethods)
			require.Equal(t, []string{"publickey"}, ctx.PartialSuccessMethods)
			require.Equal(t, []string{"none"}, ctx.TriedMethods)
			return nil
		},
	}
}

func seqPublicKeyAcceptedThenKbdIntThenTwoPersonAuth(t *testing.T, requestID chan<- string) []func(*gossh.ClientAuthContext) gossh.AuthMethod {
	return append(seqPublicKeyAcceptedThenKbdInt(t), func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
		t.Helper()
		require.Equal(t, []string{"keyboard-interactive"}, ctx.AllowedMethods)
		require.Equal(t, []string{"publickey", "keyboard-interactive"}, ctx.PartialSuccessMethods)
		require.Equal(t, []string{"none"}, ctx.TriedMethods)
		return gossh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) (answers []string, err error) {
			t.Helper()
			assert.Empty(t, questions)
			assert.Empty(t, echos)
			assert.Contains(t, name, "Waiting for approval")
			require.Contains(t, instruction, "Request ID: ")
			idStr := strings.TrimPrefix(instruction, "Request ID: ")
			requestID <- idStr
			return nil, nil
		})
	})
}

func seqPublicKeyRejected(t *testing.T) []func(*gossh.ClientAuthContext) gossh.AuthMethod {
	return []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod{
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			t.Helper()
			require.Equal(t, []string{"publickey"}, ctx.AllowedMethods)
			require.Empty(t, ctx.PartialSuccessMethods)
			require.Equal(t, []string{"none"}, ctx.TriedMethods)
			return nil
		},
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			t.Helper()
			// second publickey attempt will fail (assuming only one configured key)
			require.Equal(t, []string{"publickey"}, ctx.AllowedMethods)
			require.Empty(t, ctx.PartialSuccessMethods)
			require.Equal(t, []string{"none", "publickey"}, ctx.TriedMethods)
			return nil
		},
	}
}

func seqDeniedImmediately(t *testing.T) []func(*gossh.ClientAuthContext) gossh.AuthMethod {
	return []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod{
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			t.Helper()
			require.Equal(t, []string{"publickey"}, ctx.AllowedMethods)
			require.Empty(t, ctx.PartialSuccessMethods)
			require.Equal(t, []string{"none"}, ctx.TriedMethods)
			return nil
		},
	}
}

// By default, when using the ssh.PublicKeys auth method with multiple keys,
// if one of them is rejected then the ssh client will silently attempt the
// others without going through the auth callback first. So we have to return
// separate AuthMethod instances with one public key per attempt.
//
// Returning a non-nil AuthMethod from the callback overrides the configured
// methods from the Auth field, so all the methods for the whole sequence
// need to be passed in here.
func seqPublicKeyAcceptedAfter1RetryThenKbdInit(t *testing.T, keys [2]gossh.Signer, kbdInt gossh.AuthMethod) []func(*gossh.ClientAuthContext) gossh.AuthMethod {
	if !future {
		// if the test case calls this at all, the scenario is not supported
		t.Skip("not implemented in this version")
	}

	return []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod{
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			t.Helper()
			require.Equal(t, []string{"publickey"}, ctx.AllowedMethods)
			require.Empty(t, ctx.PartialSuccessMethods)
			require.Equal(t, []string{"none"}, ctx.TriedMethods)
			return gossh.PublicKeys(keys[0])
		},
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			t.Helper()
			require.Equal(t, []string{"publickey"}, ctx.AllowedMethods)
			require.Empty(t, ctx.PartialSuccessMethods)
			require.Equal(t, []string{"none", "publickey"}, ctx.TriedMethods)
			return gossh.PublicKeys(keys[1])
		},
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			t.Helper()
			require.Equal(t, []string{"keyboard-interactive"}, ctx.AllowedMethods)
			require.Equal(t, []string{"publickey"}, ctx.PartialSuccessMethods)
			require.Equal(t, []string{"none", "publickey"}, ctx.TriedMethods)
			return kbdInt
		},
	}
}

const (
	sshErrMsgPublicKeyAuthFailedNoMethodsRemain = "ssh: unable to authenticate, attempted methods [none publickey], no supported methods remain"
	sshErrMsgDisconnectPermissionDenied         = "ssh: handshake failed: ssh: disconnect, reason 2: \"Permission Denied\""
)

var sshErrMsgPublicKeyAuthFailed = func() string {
	if !future {
		return sshErrMsgDisconnectPermissionDenied
	}
	return sshErrMsgPublicKeyAuthFailedNoMethodsRemain
}()

func (s *SSHTestSuite) TestNormalSession() {
	rt := s.InitRouteTests([]PublicKeyType{Regular, CertKey})

	// Different users are used for each subtest case, otherwise earlier tests
	// can affect later tests due to sessions/session bindings persisting.
	//
	// Users are referenced in PPL templates and within the test body using
	// placeholder numbers which are expanded to email addresses, public keys,
	// etc. corresponding to those users. The users are created ahead of time
	// with a predictable naming scheme.
	//
	// Placeholders with the same number expand to different users in each
	// route test (calls to AddRouteTest), for example `{{ routeUserEmail 1 }}`
	// will expand to "route1-user1@example.com" for the first test, then
	// "route2-user1@example.com" for the second test, and so on. The placeholder
	// numbers in the ppl template functions and the RouteTestAPI functions are
	// used the same way and refer to the same users.
	//
	// Calls to `s.Run()` within a route test are only for logical grouping of
	// test cases and use the same placeholder scope. This means if you call
	// api.RouteUserEmail(1) in separate s.Run() subtests within a single route
	// test, it will expand to the same user. Be careful of copy-paste errors.
	//
	// Some utility functions like newClientConfig will keep track of
	// users and fail if the same user is passed in twice for any given top-level
	// test.
	//
	// The tests defined by AddRouteTest may generate multiple copies of the
	// subtests with different users, for each public key type passed to
	// InitRouteTests.

	rt.AddRouteTest(`
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
`, func(api RouteTestAPI) {
		s.Run("authorized via email", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("email unauthorized", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
	})

	rt.AddRouteTest(`
allow:
  and:
    - ssh_publickey:
        - "{{ routeUserPublicKey 1 }}"
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
`, func(api RouteTestAPI) {
		s.Run("authorized via email and public key", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("public key unauthorized", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		})
	})

	rt.AddRouteTest(`
allow:
  and:
    - ssh_publickey:
      - "{{ routeUserPublicKey 1 }}"
      - "{{ routeUserPublicKey 2 }}"
      - "{{ routeUserPublicKey 3 }}"
      - "{{ routeUserPublicKey 4 }}"
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 3 }}"
`, func(api RouteTestAPI) {
		s.Run("authorized via email and public key", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("public key matches criteria but email is unauthorized", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
		s.Run("public key accepted after retry", func() {
			randomKey := newSignerFromKey(s.T(), newSSHKey(s.T()))
			cc := s.newClientConfig(api.RouteUserName(3), api.RouteName(), api.RouteUserEmail(3))
			cc.Auth = nil
			verify := expectAuthSequence(s.T(), cc,
				seqPublicKeyAcceptedAfter1RetryThenKbdInit(s.T(),
					[2]gossh.Signer{randomKey, s.lookupUser(api.RouteUserEmail(3)).SSHKey},
					gossh.KeyboardInteractive(func(_, instruction string, _ []string, _ []bool) (answers []string, err error) {
						return s.challengeImpl.Do(s.env.Context(), instruction, api.RouteUserEmail(3))
					})))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("public key accepted after retry but email is unauthorized", func() {
			randomKey := newSignerFromKey(s.T(), newSSHKey(s.T()))
			cc := s.newClientConfig(api.RouteUserName(4), api.RouteName(), api.RouteUserEmail(4))
			cc.Auth = nil
			verify := expectAuthSequence(s.T(), cc,
				seqPublicKeyAcceptedAfter1RetryThenKbdInit(s.T(),
					[2]gossh.Signer{randomKey, s.lookupUser(api.RouteUserEmail(4)).SSHKey},
					gossh.KeyboardInteractive(func(_, instruction string, _ []string, _ []bool) (answers []string, err error) {
						return s.challengeImpl.Do(s.env.Context(), instruction, api.RouteUserEmail(4))
					})))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
	})

	if runtime.GOOS == "linux" {
		rt.AddRouteTest(`
allow:
  and:
    - authenticated_user: {}
deny:
  or:
    - source_ip: "127.0.0.1"
`, func(api RouteTestAPI) {
			s.Run("source ip unauthorized", func() {
				cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
				verify := expectAuthSequence(s.T(), cc, seqDeniedImmediately(s.T()))
				defer verify()
				_, err := s.upstream.Dial(cc)
				s.ErrorContains(err, "Permission Denied")
			})
			s.Run("source ip not unauthorized", func() {
				cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
				verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
				defer verify()

				client, err := s.dialFrom127002(cc)
				s.Require().NoError(err)

				VerifyWorkingShell(s.T(), client)
				client.Close()
			})
		})
	}

	rt.AddRouteTest(`
allow:
  and:
    - authenticated_user: {}
deny:
  or:
    - ssh_username: "root"
    - ssh_publickey: "{{ routeUserPublicKey 3 }}"
`, func(api RouteTestAPI) {
		s.Run("ssh username denied", func() {
			cc := s.newClientConfig("root", api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqDeniedImmediately(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
		s.Run("ssh username not denied", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("ssh public key denied", func() {
			cc := s.newClientConfig(api.RouteUserName(3), api.RouteName(), api.RouteUserEmail(3))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		})
		s.Run("ssh public key not denied", func() {
			cc := s.newClientConfig(api.RouteUserName(4), api.RouteName(), api.RouteUserEmail(4))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
	})

	if runtime.GOOS == "linux" {
		rt.AddRouteTest(`
allow:
  and:
    - source_ip: "127.0.0.2"
    - ssh_username: "shared"
    - authenticated_user: {}
`, func(api RouteTestAPI) {
			s.Run("source ip not allowed", func() {
				cc := s.newClientConfig("shared", api.RouteName(), api.RouteUserEmail(1))
				verify := expectAuthSequence(s.T(), cc, seqDeniedImmediately(s.T()))
				defer verify()
				_, err := s.upstream.Dial(cc)
				s.ErrorContains(err, "Permission Denied")
			})
			s.Run("source ip allowed, but username not allowed", func() {
				cc := s.newClientConfig("root", api.RouteName(), api.RouteUserEmail(2))
				verify := expectAuthSequence(s.T(), cc, seqDeniedImmediately(s.T()))
				defer verify()
				_, err := s.dialFrom127002(cc)
				s.ErrorContains(err, "Permission Denied")
			})
			s.Run("source ip and username allowed", func() {
				cc := s.newClientConfig("shared", api.RouteName(), api.RouteUserEmail(3))
				verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
				defer verify()

				client, err := s.dialFrom127002(cc)
				s.Require().NoError(err)

				VerifyWorkingShell(s.T(), client)
				client.Close()
			})
			s.Run("neither source ip nor username allowed", func() {
				cc := s.newClientConfig("root", api.RouteName(), api.RouteUserEmail(4))
				verify := expectAuthSequence(s.T(), cc, seqDeniedImmediately(s.T()))
				defer verify()
				_, err := s.upstream.Dial(cc)
				s.ErrorContains(err, "Permission Denied")
			})
		})
	}

	rt.AddRouteTest(`
allow:
  and:
    - ssh_publickey: "{{ routeUserPublicKey 2 }}"
    - authenticated_user: {}
deny:
  or:
    - ssh_publickey: "{{ routeUserPublicKey 3 }}"
`, func(api RouteTestAPI) {
		s.Run("public key not allowed", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		})
		s.Run("public key allowed and not denied", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("public key denied", func() {
			cc := s.newClientConfig(api.RouteUserName(3), api.RouteName(), api.RouteUserEmail(3))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		})
	})

	rt.AddRouteTest(`
allow:
  and:
    - ssh_publickey: "{{ routeUserPublicKey 2 }}"
    - authenticated_user: {}
`, func(api RouteTestAPI) {
		s.Run("public key not allowed", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		})
		s.Run("public key allowed", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
	})

	rt.AddRouteTest(`
allow:
  and:
    - ssh_publickey:
        - "{{ routeUserPublicKey 2 }}"
`, func(api RouteTestAPI) {
		// note: this policy is invalid, but that only becomes apparent after
		// successfully authenticating with a public key (to avoid giving up too
		// much information about what the policy might be)
		s.Run("public key unauthorized", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		})
		s.Run("public key accepted, but unauthorized due to missing session criteria", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			if !future {
				// Enable only the publickey handler here. In the current version this is equivalent to
				// "allow any authenticated user" so if the kbdint handler is enabled, it will just be used
				// as normal and the client will be allowed in, and the sequence asserts are disabled so
				// that check doesn't happen. In the future this is treated as an invalid configuration and
				// keyboard-interactive is never reached (but in that case we want to keep the handler
				// enabled to test that the sequence doesn't reach the point where it would be used)
				cc.Auth = []gossh.AuthMethod{cc.Auth[0]}
			}
			verify := expectAuthSequence(s.T(), cc, []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod{
				func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
					s.Require().Equal([]string{"publickey"}, ctx.AllowedMethods)
					s.Require().Empty(ctx.PartialSuccessMethods)
					s.Require().Equal([]string{"none"}, ctx.TriedMethods)
					return nil
				},
			})
			defer verify()
			_, err := s.upstream.Dial(cc)
			if !future {
				s.ErrorContains(err, "attempted methods [none], no supported methods remain")
			} else {
				s.ErrorContains(err, "Permission Denied")
			}
		})
	})

	rt.AddRouteTest(`
allow:
  and:
    - accept: {}
`, func(api RouteTestAPI) {
		s.Run("unauthorized due to invalid route", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			if !future {
				// see above
				cc.Auth = []gossh.AuthMethod{cc.Auth[0]}
			}
			verify := expectAuthSequence(s.T(), cc, []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod{
				func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
					s.T().Helper()
					s.Require().Equal([]string{"publickey"}, ctx.AllowedMethods)
					s.Require().Empty(ctx.PartialSuccessMethods)
					s.Require().Equal([]string{"none"}, ctx.TriedMethods)
					return nil
				},
			})
			defer verify()
			_, err := s.upstream.Dial(cc)
			if !future {
				s.ErrorContains(err, "attempted methods [none], no supported methods remain")
			} else {
				s.ErrorContains(err, "Permission Denied")
			}
		})
	})

	rt.AddRouteTest(`
allow:
  and:
    - ssh_ca: "{{ .ClientCAKey }}"
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 2 }}"
          - "{{ routeUserEmail 3 }}"
`, func(api RouteTestAPI) {
		s.Run("authorized cert key", func() {
			user := s.lookupUser(api.RouteUserEmail(1))
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), user.Email)
			if user.PublicKeyType != CertKey {
				newRandomKey := newSignerFromKey(s.T(), newSSHKey(s.T()))
				certKey := s.toCertKey(newRandomKey, []string{api.RouteUserName(1)})
				cc.Auth = []gossh.AuthMethod{
					gossh.PublicKeys(certKey),
					gossh.KeyboardInteractive(func(_, instruction string, _ []string, _ []bool) (answers []string, err error) {
						return s.challengeImpl.Do(s.env.Context(), instruction, user.Email)
					}),
				}
			}
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})

		s.Run("cert key signed by wrong ca", func() {
			user := s.lookupUser(api.RouteUserEmail(2))
			randomUserKey := newSignerFromKey(s.T(), newSSHKey(s.T()))
			wrongCaSigner := newSignerFromKey(s.T(), newSSHKey(s.T()))
			cert := &gossh.Certificate{
				CertType:        gossh.UserCert,
				Key:             randomUserKey.PublicKey(),
				ValidPrincipals: []string{api.RouteUserName(2)},
				ValidAfter:      uint64(time.Now().Add(-1 * time.Minute).Unix()),
				ValidBefore:     uint64(time.Now().Add(1 * time.Hour).Unix()),
			}
			s.Require().NoError(cert.SignCert(rand.Reader, wrongCaSigner))

			certKey, err := gossh.NewCertSigner(cert, randomUserKey)
			s.Require().NoError(err)

			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), user.Email)
			cc.Auth = []gossh.AuthMethod{
				gossh.PublicKeys(certKey),
				gossh.KeyboardInteractive(func(_, instruction string, _ []string, _ []bool) (answers []string, err error) {
					return s.challengeImpl.Do(s.env.Context(), instruction, user.Email)
				}),
			}
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
			defer verify()
			_, err = s.upstream.Dial(cc)
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		})

		s.Run("cert key with invalid principal", func() {
			user := s.lookupUser(api.RouteUserEmail(3))
			wrongUsername := api.RouteUserName(2)
			if user.PublicKeyType == CertKey {
				cc := s.newClientConfig(wrongUsername, api.RouteName(), user.Email)
				verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
				defer verify()
				_, err := s.upstream.Dial(cc)
				s.ErrorContains(err, sshErrMsgPublicKeyAuthFailedNoMethodsRemain)
			} else {
				randomUserKey := newSignerFromKey(s.T(), newSSHKey(s.T()))
				certKey := s.toCertKey(randomUserKey, []string{api.RouteUserName(3)})
				cc := s.newClientConfig(wrongUsername, api.RouteName(), user.Email)
				cc.Auth = []gossh.AuthMethod{
					gossh.PublicKeys(certKey),
				}
				verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
				defer verify()
				_, err := s.upstream.Dial(cc)
				s.ErrorContains(err, sshErrMsgPublicKeyAuthFailedNoMethodsRemain)
			}
		})
	})

	rt.AddRouteTest(`
allow:
  and:
    - ssh_username_matches_email: {}
    - domain: "example.com"
`, func(api RouteTestAPI) {
		s.Run("username matching email", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("username not matching email", func() {
			// In this case the public key will be accepted initially, because a
			// session is required to match the username against an email. Once the
			// session is obtained, then the request will be denied
			cc := s.newClientConfig("wrongusername", api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
	})

	rt.AddRouteTest(`
allow:
  and:
    - ssh_username_matches_claim: "user"
    - email: "{{ routeUserEmail 1 }}"
`, func(api RouteTestAPI) {
		s.Run("username matching claim", func() {
			// the "user" claim is set up to be "route#-user#"
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("username not matching claim", func() {
			cc := s.newClientConfig("wrongusername", api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
	})

	rt.AddRouteTest(`
allow:
  and:
    - email: "{{ routeUserEmail 1 }}"
deny:
  and:
    - email: "{{ routeUserEmail 1 }}"
`, func(api RouteTestAPI) {
		s.Run("email allowed and denied", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
		s.Run("email neither allowed nor denied", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
	})

	dialAndApproveRequest := func(cc *gossh.ClientConfig, addMetadata ...map[string]string) (*gossh.Client, error) {
		s.T().Helper()
		requestID := make(chan string, 1)
		verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdIntThenTwoPersonAuth(s.T(), requestID))
		defer verify()
		go func() {
			select {
			case id := <-requestID:
				s.fetchAndUpdateStreamAccessRequest(id, func(_ *databroker.Record, req *session.StreamAccessRequest) {
					req.State = session.StreamAccessRequest_APPROVED
					if len(addMetadata) != 0 {
						req.Metadata = addMetadata[0]
					}
				})
			case <-s.T().Context().Done():
			}
		}()
		client, err := s.upstream.Dial(cc)
		return client, err
	}

	dialAndDenyRequest := func(cc *gossh.ClientConfig, addMetadata ...map[string]string) (*gossh.Client, error) {
		s.T().Helper()
		requestID := make(chan string, 1)
		verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdIntThenTwoPersonAuth(s.T(), requestID))
		defer verify()
		go func() {
			select {
			case id := <-requestID:
				s.fetchAndUpdateStreamAccessRequest(id, func(_ *databroker.Record, req *session.StreamAccessRequest) {
					req.State = session.StreamAccessRequest_DENIED
					if len(addMetadata) != 0 {
						req.Metadata = addMetadata[0]
					}
				})
			case <-s.T().Context().Done():
			}
		}()
		return s.upstream.Dial(cc)
	}

	accessRequestTest := func(api RouteTestAPI) {
		s.Run("request approved", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("request denied", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			_, err := dialAndDenyRequest(cc)
			s.ErrorContains(err, "Permission Denied")
		})
	}
	// these policies should be equivalent
	rt.AddRouteTest(`
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 2 }}"
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		accessRequestTest(api)
	})
	rt.AddRouteTest(`
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 2 }}"
deny:
  nor:
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		accessRequestTest(api)
	})
	rt.AddRouteTest(`
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 2 }}"
deny:
  not:
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		accessRequestTest(api)
	})

	misconfiguredAccessRequestIgnoredTest := func(api RouteTestAPI) {
		s.T().Helper()
		cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
		verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
		defer verify()
		client, err := s.upstream.Dial(cc)
		s.Require().NoError(err)
		VerifyWorkingShell(s.T(), client)
		client.Close()
	}
	rt.AddRouteTest(`
allow:
  not:
    - email:
        in: ["{{ routeUserEmail 2 }}"]
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		misconfiguredAccessRequestIgnoredTest(api)
	})
	rt.AddRouteTest(`
allow:
  and:
    - email: "{{ routeUserEmail 1 }}"
deny:
  or:
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		misconfiguredAccessRequestIgnoredTest(api)
	})
	rt.AddRouteTest(`
allow:
  not:
    - email:
        in: ["{{ routeUserEmail 2 }}"]
    - ssh_access_request_approved: {}
deny:
  or:
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		misconfiguredAccessRequestIgnoredTest(api)
	})
	// if the policy is contradictory, it must not cause an infinite loop of
	// requests
	rt.AddRouteTest(`
allow:
  and:
    - email: "{{ routeUserEmail 1 }}"
    - ssh_access_request_approved: {}
deny:
  and:
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
		requestID := make(chan string, 1)
		verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdIntThenTwoPersonAuth(s.T(), requestID))
		defer verify()
		go func() {
			select {
			case id := <-requestID:
				s.fetchAndUpdateStreamAccessRequest(id, func(_ *databroker.Record, req *session.StreamAccessRequest) {
					req.State = session.StreamAccessRequest_APPROVED
				})
			case <-s.T().Context().Done():
			}
		}()
		defer verify()
		_, err := s.upstream.Dial(cc)
		s.ErrorContains(err, "Permission Denied")
	})

	// same for duplicate conditions (the second condition should be a no-op)
	rt.AddRouteTest(`
allow:
  and:
    - email: "{{ routeUserEmail 1 }}"
    - ssh_access_request_approved: {}
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
		client, err := dialAndApproveRequest(cc)
		s.Require().NoError(err)
		VerifyWorkingShell(s.T(), client)
		client.Close()
	})

	// redundant conditions
	rt.AddRouteTest(`
allow:
  and:
    - email: "{{ routeUserEmail 1 }}"
    - ssh_access_request_approved: {}
deny:
  nor:
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
		client, err := dialAndApproveRequest(cc)
		s.Require().NoError(err)
		VerifyWorkingShell(s.T(), client)
		client.Close()
	})

	// approve with metadata
	rt.AddRouteTest(`
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 2 }}"
          - "{{ routeUserEmail 3 }}"
          - "{{ routeUserEmail 4 }}"
          - "{{ routeUserEmail 5 }}"
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		s.Run("recording override enable", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			_, err := dialAndApproveRequest(cc, map[string]string{
				"session_recording_override": "enabled",
			})
			// the channel filter won't exist here, and envoy will send an error containing the filter name
			s.ErrorContains(err, "authorization server requested an unknown channel filter: 'session_recording'")
		})
		s.Run("mirroring enabled", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			_, err := dialAndApproveRequest(cc, map[string]string{
				"session_mirroring_receiver": "fake-cluster-id;127.0.0.1:12345",
			})
			// same as above, but enable the mirroring filter instead
			s.ErrorContains(err, "authorization server requested an unknown channel filter: 'session_mirroring'")
		})
		// various internal error cases
		s.Run("receiver string is invalid", func() {
			cc := s.newClientConfig(api.RouteUserName(3), api.RouteName(), api.RouteUserEmail(3))
			_, err := dialAndApproveRequest(cc, map[string]string{
				"session_mirroring_receiver": "invalid-format",
			})
			s.ErrorContains(err, "malformed receiver string")
		})
		s.Run("receiver port missing", func() {
			cc := s.newClientConfig(api.RouteUserName(4), api.RouteName(), api.RouteUserEmail(4))
			_, err := dialAndApproveRequest(cc, map[string]string{
				"session_mirroring_receiver": "fake-cluster-id;127.0.0.1",
			})
			s.ErrorContains(err, "address 127.0.0.1: missing port in address")
		})
		s.Run("receiver port invalid", func() {
			cc := s.newClientConfig(api.RouteUserName(5), api.RouteName(), api.RouteUserEmail(5))
			_, err := dialAndApproveRequest(cc, map[string]string{
				"session_mirroring_receiver": "fake-cluster-id;127.0.0.1:70000",
			})
			s.ErrorContains(err, "value out of range")
		})
	})
	rt.AddRouteTest(`
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 2 }}"
    - ssh_access_request_approved: {}
`, func(api RouteTestAPI) {
		s.Run("recording override disable", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			client, err := dialAndApproveRequest(cc, map[string]string{
				"session_recording_override": "disabled",
			})
			// if recording is successfully disabled, then the connection won't error
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("mirroring enabled", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			_, err := dialAndApproveRequest(cc, map[string]string{
				"session_recording_override": "disabled",
				"session_mirroring_receiver": "fake-cluster-id;127.0.0.1:12345",
			})
			s.ErrorContains(err, "authorization server requested an unknown channel filter: 'session_mirroring'")
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SessionRecording = nullable.From(config.SessionRecording{
			Enabled: nullable.From(true),
		})
	}))

	// enforced policies
	rt.AddRouteTest("", func(api RouteTestAPI) {
		cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
		verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
		defer verify()
		client, err := s.upstream.Dial(cc)
		s.Require().NoError(err)
		VerifyWorkingShell(s.T(), client)
		client.Close()
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.ShowErrorDetails = true
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - email: "{{ routeUserEmail 1 }}"
    - ssh_username_matches_email: {}
`,
			},
		)
	}))

	rt.AddRouteTest(`
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 2 }}"
`, func(api RouteTestAPI) {
		s.Run("user 1 email accepted but public key denied", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		})
		s.Run("user 2 email accepted and public key not denied", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.ShowErrorDetails = true
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
deny:
  and:
    - ssh_publickey:
        - "{{ routeUserPublicKey 1 }}"
`,
			},
		)
	}))

	rt.AddRouteTest("", func(api RouteTestAPI) {
		s.Run("log in with username matching email", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("log in with other username", func() {
			cc := s.newClientConfig("other-username", api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})

		// these two cases should both pass the sessionless evaluation because the
		// first policy can't be determined without the user email
		s.Run("denied with no matching username", func() {
			cc := s.newClientConfig("no-matching-user", api.RouteName(), api.RouteUserEmail(3))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.Require().ErrorContains(err, "Permission Denied")
		})
		s.Run("denied with no matching email", func() {
			cc := s.newClientConfig(api.RouteUserName(4), api.RouteName(), api.RouteUserEmail(4))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.Require().ErrorContains(err, "Permission Denied")
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 3 }}"
    - ssh_username_matches_email: {}
`,
			},
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - email: "{{ routeUserEmail 2 }}"
    - ssh_username: other-username
`,
			},
		)
	}))

	rt.AddRouteTest("", func(api RouteTestAPI) {
		s.Run("log in with user 1", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("log in with user 2", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})

		s.Run("log in with user 3 then request denied", func() {
			cc := s.newClientConfig(api.RouteUserName(3), api.RouteName(), api.RouteUserEmail(3))
			_, err := dialAndDenyRequest(cc)
			s.ErrorContains(err, "Permission Denied")
		})
		s.Run("log in with user 2 then request denied", func() {
			cc := s.newClientConfig(api.RouteUserName(4), api.RouteName(), api.RouteUserEmail(4))
			_, err := dialAndDenyRequest(cc)
			s.ErrorContains(err, "Permission Denied")
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 3 }}"
    - ssh_access_request_approved: {}
`,
			},
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - email:
        in:
          - "{{ routeUserEmail 2 }}"
          - "{{ routeUserEmail 4 }}"
    - ssh_access_request_approved: {}
`,
			},
		)
	}))

	rt.AddRouteTest("", func(api RouteTestAPI) {
		s.Run("user 1 requires access request", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("user 2 does not require access request", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - email: "{{ routeUserEmail 1 }}"
    - ssh_access_request_approved: {}
`,
			},
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - email: "{{ routeUserEmail 2 }}"
`,
			},
		)
	}))

	rt.AddRouteTest(`
allow:
  and:
    - accept: {}`, func(api RouteTestAPI) {
		s.Run("user 1 requires access request", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("user 2 does not require access request", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("other users denied", func() {
			cc := s.newClientConfig(api.RouteUserName(3), api.RouteName(), api.RouteUserEmail(3))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
deny:
  and:
    - email:
        not_in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 2 }}"
`,
			},
			config.SubPolicy{
				SourcePPL: `
deny:
  not:
    - ssh_access_request_approved: {}
`,
			},
		)
	}))

	rt.AddRouteTest(`
allow:
  and:
    - accept: {}`, func(api RouteTestAPI) {
		s.Run("access request required", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - reject: {}
deny:
  not:
    - ssh_access_request_approved: {}
`,
			},
		)
	}))

	rt.AddRouteTest(``, func(api RouteTestAPI) {
		s.Run("access request required", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - accept: {}
`,
			},
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - ssh_access_request_approved: {}
deny:
  nor:
    - ssh_access_request_approved: {}
    - email: "{{ routeUserEmail 1 }}"
`,
			},
		)
	}))

	rt.AddRouteTest(``, func(api RouteTestAPI) {
		s.Run("user 1 email denied", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
		s.Run("user 2 allowed with access request", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - accept: {}
`,
			},
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - ssh_access_request_approved: {}
deny:
  nor:
    - ssh_access_request_approved: {}
    - email: "{{ routeUserEmail 2 }}"
`,
			},
		)
	}))

	rt.AddRouteTest("", func(api RouteTestAPI) {
		s.Run("deny from partial eval", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		})
		s.Run("log in with user 2", func() {
			cc := s.newClientConfig(api.RouteUserName(2), api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - email: "{{ routeUserEmail 1 }}"
    - ssh_publickey: "{{ routeUserPublicKey 2 }}"
`,
			},
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - email: "{{ routeUserEmail 2 }}"
    - ssh_publickey: "{{ routeUserPublicKey 2 }}"
`,
			},
		)
	}))

	rt.AddRouteTest("", func(api RouteTestAPI) {
		s.Run("user allowed with matching username", func() {
			cc := s.newClientConfig(api.RouteUserName(1), api.RouteName(), api.RouteUserEmail(1))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("non-admin user disallowed with non-matching username", func() {
			cc := s.newClientConfig("notuser2", api.RouteName(), api.RouteUserEmail(2))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
		s.Run("non-admin user not allowed root", func() {
			cc := s.newClientConfig("root", api.RouteName(), api.RouteUserEmail(3))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
		s.Run("admin user allowed with matching username", func() {
			cc := s.newClientConfig(api.RouteUserName(4), api.RouteName(), api.RouteUserEmail(4))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("admin user allowed root with access request", func() {
			cc := s.newClientConfig("root", api.RouteName(), api.RouteUserEmail(5))
			client, err := dialAndApproveRequest(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
		s.Run("admin user disallowed with non-matching non-root username", func() {
			cc := s.newClientConfig("notuser6", api.RouteName(), api.RouteUserEmail(6))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			_, err := s.upstream.Dial(cc)
			s.ErrorContains(err, "Permission Denied")
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			// users 1-6 can access the route
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - ssh_username_matches_email: {}
    - email:
        in:
          - "{{ routeUserEmail 1 }}"
          - "{{ routeUserEmail 2 }}"
          - "{{ routeUserEmail 3 }}"
          - "{{ routeUserEmail 4 }}"
          - "{{ routeUserEmail 5 }}"
          - "{{ routeUserEmail 6 }}"
`,
			},
			config.SubPolicy{
				SourcePPL: `
allow:
  and:
    - ssh_username: root
    - email:
        in:
          - "{{ routeUserEmail 4 }}"
          - "{{ routeUserEmail 5 }}"
          - "{{ routeUserEmail 6 }}"
`,
			},
			// in all cases, access requests are required for root username
			config.SubPolicy{
				SourcePPL: `
deny:
  not:
    - ssh_username:
        not_in: [root]
    - ssh_access_request_approved: {}
`,
			},
		)
	}))

	rt.AddRouteTest(`
deny:
  not:
    - ssh_username_matches_email: {}
`, func(api RouteTestAPI) {
		for i := 1; i <= 4; i++ {
			s.Run(fmt.Sprintf("user %d denied by public key", i), func() {
				cc := s.newClientConfig(api.RouteUserName(i), api.RouteName(), api.RouteUserEmail(i))
				verify := expectAuthSequence(s.T(), cc, seqPublicKeyRejected(s.T()))
				defer verify()
				_, err := s.upstream.Dial(cc)
				s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
			})
		}
		for i := 5; i <= 6; i++ {
			s.Run(fmt.Sprintf("user %d denied by email", i), func() {
				cc := s.newClientConfig(api.RouteUserName(i), api.RouteName(), api.RouteUserEmail(i))
				verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
				defer verify()
				_, err := s.upstream.Dial(cc)
				s.ErrorContains(err, "Permission Denied")
			})
		}
		s.Run("user 7 allowed", func() {
			cc := s.newClientConfig(api.RouteUserName(7), api.RouteName(), api.RouteUserEmail(7))
			verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
			defer verify()
			client, err := s.upstream.Dial(cc)
			s.Require().NoError(err)
			VerifyWorkingShell(s.T(), client)
			client.Close()
		})
	}, WithEditPolicyFunc(func(p *config.Policy) {
		p.SubPolicies = append(
			p.SubPolicies,
			config.SubPolicy{
				SourcePPL: `
allow:
  not:
    - ssh_publickey: "{{ routeUserPublicKey 1 }}"
    - ssh_publickey: "{{ routeUserPublicKey 3 }}"
    - email: "{{ routeUserEmail 2 }}"
    - email: "{{ routeUserEmail 6 }}"
`,
			},
			config.SubPolicy{
				SourcePPL: `
deny:
  or:
    - ssh_publickey: "{{ routeUserPublicKey 2 }}"
    - ssh_publickey: "{{ routeUserPublicKey 4 }}"
    - email: "{{ routeUserEmail 1 }}"
    - email: "{{ routeUserEmail 5 }}"
`,
			},
		)
	}))

	rt.Start()

	s.Run("internal cli", func() {
		cc := s.newClientConfig("userA", "", "userA@example.com")
		verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
		defer verify()
		client, err := s.upstream.Dial(cc)
		s.Require().NoError(err)
		client.Close()
	})
}

func (s *SSHTestSuite) TestReuseAuthorizedSession() {
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "userA@example.com"
`,
		},
		{
			Name: "route2",
			PPLTemplate: `
allow:
  and:
    - ssh_publickey:
        - "{{ userPublicKey "userA@example.com" }}"
    - email:
        is: "userA@example.com"
`,
		},
		{
			Name: "route3",
			PPLTemplate: `
allow:
  and:
    - ssh_publickey:
        - "{{ userPublicKey "userB@example.com" }}"
    - email:
        is: "userB@example.com"
`,
		},
		{
			Name: "route4",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "userB@example.com"
`,
		},
	})

	publicKeyMethodOnly := []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod{
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			s.T().Helper()
			s.Require().Equal([]string{"publickey"}, ctx.AllowedMethods)
			s.Require().Empty(ctx.PartialSuccessMethods)
			s.Require().Equal([]string{"none"}, ctx.TriedMethods)
			return nil
		},
	}

	publicKeyMethodFailure := []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod{
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			s.T().Helper()
			s.Require().Equal([]string{"publickey"}, ctx.AllowedMethods)
			s.Require().Empty(ctx.PartialSuccessMethods)
			s.Require().Equal([]string{"none"}, ctx.TriedMethods)
			return nil
		},
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			s.T().Helper()
			s.Require().Equal([]string{"publickey"}, ctx.AllowedMethods)
			s.Require().Empty(ctx.PartialSuccessMethods)
			s.Require().Equal([]string{"none", "publickey"}, ctx.TriedMethods)
			return nil
		},
	}

	// Log into the internal CLI first to create the session

	{
		cc := s.newClientConfig("userA", "", "userA@example.com")
		verify := expectAuthSequence(s.T(), cc, seqPublicKeyAcceptedThenKbdInt(s.T()))
		client, err := s.upstream.Dial(cc)
		s.Require().NoError(err)
		verify()
		s.Require().NoError(client.Close())
	}
	if s.T().Failed() {
		return
	}

	// Log in a few times to a route which this session is authorized for
	for range 5 {
		cc := s.newClientConfig("userA", "route1", "userA@example.com")
		verify := expectAuthSequence(s.T(), cc, publicKeyMethodOnly)
		client, err := s.upstream.Dial(cc)
		s.Require().NoError(err)
		verify()
		VerifyWorkingShell(s.T(), client)
		s.Require().NoError(client.Close())
	}

	// Log into a different route with the same session
	{
		cc := s.newClientConfig("userA", "route2", "userA@example.com")
		verify := expectAuthSequence(s.T(), cc, publicKeyMethodOnly)
		client, err := s.upstream.Dial(cc)
		s.Require().NoError(err)
		VerifyWorkingShell(s.T(), client)
		s.Require().NoError(client.Close())
		verify()
	}

	// Try to log into other routes which are not authorized for this session
	{
		cc := s.newClientConfig("userA", "route3", "userA@example.com")
		verify := expectAuthSequence(s.T(), cc, publicKeyMethodFailure)
		_, err := s.upstream.Dial(cc)
		if !future {
			s.Require().ErrorContains(err, sshErrMsgPublicKeyAuthFailedNoMethodsRemain)
		} else {
			s.Require().ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		}
		verify()
	}
	{
		cc := s.newClientConfig("userA", "route4", "userA@example.com")
		verify := expectAuthSequence(s.T(), cc, publicKeyMethodOnly)
		_, err := s.upstream.Dial(cc)
		s.Require().ErrorContains(err, "Permission Denied")
		verify()
	}
}

func (s *SSHTestSuite) TestReevaluatePolicyOnConfigChange() {
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "route1-user1@example.com"
`,
		},
	})

	client, err := s.upstream.Dial(s.newClientConfig("route1-user1", "route1", "route1-user1@example.com"))
	s.Require().NoError(err)
	defer client.Close()

	sess, err := client.NewSession()
	s.Require().NoError(err)
	// make sure stdin blocks, otherwise the session will send an EOF message which
	// interferes with the test
	var w io.WriteCloser
	sess.Stdin, w = io.Pipe()
	s.T().Cleanup(func() {
		w.Close()
	})
	err = sess.Shell()
	s.Require().NoError(err)

	s.env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		for i, policy := range cfg.Options.GetAllPoliciesIndexed() {
			if policy.IsSSH() {
				for j, rule := range cfg.Options.Policies[i].Policy.Rules {
					rule.Or, rule.Nor = rule.Nor, rule.Or
					rule.And, rule.Not = rule.Not, rule.And
					cfg.Options.Policies[i].Policy.Rules[j] = rule
				}
			}
		}
	}))

	sess.Wait()
	err = client.Wait()
	s.ErrorContains(err, "ssh: disconnect, reason 2")
	s.ErrorContains(err, "Permission Denied: access denied{via_upstream}")
}

func (s *SSHTestSuite) TestAddRemoveRoutes() {
	s.start([]RouteOptions{}) // start with 0 routes
	cc := s.newClientConfig("route1-user1", "route1", "route1-user1@example.com")
	_, err := s.upstream.Dial(cc)
	s.Require().ErrorContains(err, "Permission Denied")

	s.env.Add(s.upstream.Route().
		From(values.Const("ssh://route1")).
		PPL(`
allow:
  and:
    - email:
        is: "route1-user1@example.com"
`))

	s.Require().Eventually(func() bool {
		client, err := s.upstream.Dial(cc)
		if err != nil {
			return false
		}
		defer client.Close()
		VerifyWorkingShell(s.T(), client)
		return true
	}, 2*time.Second, 200*time.Millisecond, "failed to connect to route after config update")

	s.env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		cfg.Options.Policies = nil
	}))

	s.Require().Eventually(func() bool {
		client, err := s.upstream.Dial(cc)
		if err == nil {
			_ = client.Close()
			return false
		}
		s.Assert().ErrorContains(err, "Permission Denied")
		return true
	}, 2*time.Second, 200*time.Millisecond, "expected error when connecting to removed route after config update")
}

func (s *SSHTestSuite) TestAddRemoveRouteSubset() {
	// same as above, but starting with 1 route, and adding and removing another
	// while keeping the first one
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email:
        in: ["route1-user1@example.com", "route1-user2@example.com"]
`,
		},
	})

	{
		client, err := s.upstream.Dial(s.newClientConfig("route1-user1", "route1", "route1-user1@example.com"))
		s.Require().NoError(err)
		VerifyWorkingShell(s.T(), client)
		_ = client.Close()
	}

	cc := s.newClientConfig("route2-user1", "route2", "route2-user1@example.com")
	_, err := s.upstream.Dial(cc)
	s.Require().ErrorContains(err, "Permission Denied")

	s.env.Add(s.upstream.Route().
		From(values.Const("ssh://route2")).
		PPL(`
allow:
  and:
    - email:
        is: "route2-user1@example.com"
`))

	s.Require().Eventually(func() bool {
		client, err := s.upstream.Dial(cc)
		if err != nil {
			return false
		}
		defer client.Close()
		VerifyWorkingShell(s.T(), client)
		return true
	}, 2*time.Second, 200*time.Millisecond, "failed to connect to route after config update")

	s.env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		for i, p := range cfg.Options.Policies {
			if p.From == "ssh://route2" {
				cfg.Options.Policies = slices.Delete(cfg.Options.Policies, i, i+1)
			}
		}
	}))

	s.Require().Eventually(func() bool {
		client, err := s.upstream.Dial(cc)
		if err == nil {
			_ = client.Close()
			return false
		}
		s.Assert().ErrorContains(err, "Permission Denied")
		return true
	}, 2*time.Second, 200*time.Millisecond, "expected error when connecting to removed route after config update")

	{
		client, err := s.upstream.Dial(s.newClientConfig("route1-user2", "route1", "route1-user2@example.com"))
		s.Require().NoError(err)
		VerifyWorkingShell(s.T(), client)
		_ = client.Close()
	}
}

func (s *SSHTestSuite) TestRemovingRouteShouldRevokeSession() {
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "route1-user1@example.com"
`,
		},
	})

	client, err := s.upstream.Dial(s.newClientConfig("route1-user1", "route1", "route1-user1@example.com"))
	s.Require().NoError(err)
	waitC := make(chan error, 1)
	go func() {
		waitC <- client.Wait()
	}()
	VerifyWorkingShell(s.T(), client)
	select {
	case err := <-waitC:
		s.Fail(fmt.Sprintf("unexpected error: %s", err))
	default:
	}

	s.env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		cfg.Options.Policies = nil
	}))

	select {
	case err := <-waitC:
		s.ErrorContains(err, "access denied")
	case <-time.After(5 * time.Second):
		s.Fail("timed out waiting for error")
	}
}

func (s *SSHTestSuite) TestRemovingRouteSubsetShouldRevokeSession() {
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "route1-user1@example.com"
`,
		},
		{
			Name: "route2",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "route2-user1@example.com"
`,
		},
	})

	client, err := s.upstream.Dial(s.newClientConfig("route2-user1", "route2", "route2-user1@example.com"))
	s.Require().NoError(err)
	waitC := make(chan error, 1)
	go func() {
		waitC <- client.Wait()
	}()
	VerifyWorkingShell(s.T(), client)
	select {
	case err := <-waitC:
		s.Fail(fmt.Sprintf("unexpected error: %s", err))
	default:
	}

	s.env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		for i, p := range cfg.Options.Policies {
			if p.From == "ssh://route2" {
				cfg.Options.Policies = slices.Delete(cfg.Options.Policies, i, i+1)
			}
		}
	}))

	select {
	case err := <-waitC:
		s.ErrorContains(err, "access denied")
	case <-time.After(5 * time.Second):
		s.Fail("timed out waiting for error")
	}
}

func (s *SSHTestSuite) TestTooManyPublicKeyAttempts() {
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - ssh_publickey:
      - "{{ userPublicKey "route1-user1@example.com" }}"
    - email:
        is: "route1-user1@example.com"
`,
		},
	})

	// Currently the max allowed number of failed public key attempts is 6.
	randomKeys := make([]gossh.Signer, 10)
	for i := range len(randomKeys) {
		randomKeys[i] = newSignerFromKey(s.T(), newSSHKey(s.T()))
	}
	cc := s.newClientConfig("route1-user1", "route1", "route1-user1@example.com")
	cc.Auth = []gossh.AuthMethod{
		gossh.PublicKeys(append(randomKeys, s.lookupUser("route1-user1@example.com").SSHKey)...),
		gossh.KeyboardInteractive(func(_, instruction string, _ []string, _ []bool) (answers []string, err error) {
			return s.challengeImpl.Do(s.env.Context(), instruction, "route1-user1@example.com")
		}),
	}

	verify := expectAuthSequence(s.T(), cc, []func(ctx *gossh.ClientAuthContext) gossh.AuthMethod{
		func(ctx *gossh.ClientAuthContext) gossh.AuthMethod {
			s.T().Helper()
			s.Require().Equal([]string{"publickey"}, ctx.AllowedMethods)
			s.Require().Empty(ctx.PartialSuccessMethods)
			s.Require().Equal([]string{"none"}, ctx.TriedMethods)
			return nil
		},
	})
	defer verify()
	_, err := s.upstream.Dial(cc)
	if !future {
		s.ErrorContains(err, sshErrMsgDisconnectPermissionDenied)
	} else {
		s.ErrorContains(err, "Permission Denied: too many authentication failures")
	}
}

func (s *SSHTestSuite) TestRevokeSession() {
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "route1-user1@example.com"
`,
		},
	})

	dbClient := s.env.NewDataBrokerServiceClient()
	user := s.lookupUser("route1-user1@example.com")

	client, err := s.upstream.Dial(s.newClientConfig("route1-user1", "route1", user.Email))
	s.Require().NoError(err)
	defer client.Close()

	sess, err := client.NewSession()
	s.Require().NoError(err)

	revoked := make(chan struct{})
	go func() {
		defer close(revoked)
		sess.Wait()
		err := client.Wait()
		s.ErrorContains(err, "ssh: disconnect, reason 2")
		s.ErrorContains(err, "Permission Denied: no longer authorized{via_upstream}")
	}()

	sessionBindingID := SessionBindingIDFromPublicKey(user.SSHKey.PublicKey())
	_, err = dbClient.Put(s.env.Context(), &databroker.PutRequest{
		Records: []*databroker.Record{
			{
				Type:       "type.googleapis.com/session.SessionBinding",
				Id:         sessionBindingID,
				ModifiedAt: timestamppb.Now(),
				DeletedAt:  timestamppb.Now(),
			},
		},
	})
	s.Require().NoError(err)
	select {
	case <-revoked:
	case <-time.After(10 * time.Second):
		s.Fail("timed out waiting for session to be revoked")
	}
}

func (s *SSHTestSuite) TestRevokeSessionWhileWaitingForAccessRequestApproval() {
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email: "route1-user1@example.com"
    - ssh_access_request_approved: {}
`,
		},
	})

	dbClient := s.env.NewDataBrokerServiceClient()
	user1 := s.lookupUser("route1-user1@example.com")

	errC := make(chan error, 2)
	requestID := make(chan string)
	cc := s.newClientConfigWithCallbacks("username", "route1", user1.Email, &testClientAuthCallbacks{
		onAccessRequest: requestID,
	})
	go func() {
		_, err := s.upstream.Dial(cc)
		errC <- err
	}()
	go func() {
		_, err := s.upstream.Dial(cc)
		errC <- err
	}()

	var idA, idB string // unordered
	select {
	case idA = <-requestID:
	case <-time.After(10 * time.Second):
		s.Fail("timed out waiting for first request ID")
		return
	}
	select {
	case idB = <-requestID:
	case <-time.After(10 * time.Second):
		s.Fail("timed out waiting for second request ID")
		return
	}

	for range 20 {
		if !s.Len(errC, 0, "unexpected error received from client") {
			s.FailNow((<-errC).Error())
		}
		_, err := dbClient.Get(s.env.Context(), &databroker.GetRequest{
			Type: "type.googleapis.com/session.StreamAccessRequest",
			Id:   idA,
		})
		if databroker.IsNotFound(err) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		record, err := dbClient.Get(s.env.Context(), &databroker.GetRequest{
			Type: "type.googleapis.com/session.StreamAccessRequest",
			Id:   idB,
		})
		if databroker.IsNotFound(err) {
			time.Sleep(100 * time.Millisecond)
			continue
		}

		var accessReq session.StreamAccessRequest
		s.Require().NoError(record.GetRecord().Data.UnmarshalTo(&accessReq))
		_, err = storage.DeleteDataBrokerRecord(s.env.Context(), dbClient,
			"type.googleapis.com/session.Session", accessReq.Params.SessionId)
		s.Require().NoError(err)
		for i := range 2 {
			select {
			case err := <-errC:
				s.ErrorContains(err, "Permission Denied")
			case <-time.After(10 * time.Second):
				s.Fail(fmt.Sprintf("timed out waiting for session %d to be revoked", i))
			}
		}
		return
	}
}

func (s *SSHTestSuite) TestRevokeSessionBindingWhileWaitingForAccessRequestApproval() {
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "route1-user1@example.com"
    - ssh_access_request_approved: {}
`,
		},
	})

	dbClient := s.env.NewDataBrokerServiceClient()
	user := s.lookupUser("route1-user1@example.com")

	errC := make(chan error, 1)
	requestID := make(chan string)
	go func() {
		_, err := s.upstream.Dial(s.newClientConfigWithCallbacks("username", "route1", user.Email, &testClientAuthCallbacks{
			onAccessRequest: requestID,
		}))
		errC <- err
	}()

	var id string
	select {
	case id = <-requestID:
	case <-time.After(10 * time.Second):
		s.Fail("timed out waiting for request ID")
		return
	}

	for range 20 {
		if !s.Len(errC, 0, "unexpected error received from client") {
			s.FailNow((<-errC).Error())
		}
		_, err := dbClient.Get(s.env.Context(), &databroker.GetRequest{
			Type: "type.googleapis.com/session.StreamAccessRequest",
			Id:   id,
		})
		if databroker.IsNotFound(err) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
	}

	sessionBindingID := SessionBindingIDFromPublicKey(user.SSHKey.PublicKey())
	for range 20 {
		if !s.Len(errC, 0, "unexpected error received from client") {
			s.FailNow((<-errC).Error())
		}
		_, err := dbClient.Get(s.env.Context(), &databroker.GetRequest{
			Type: "type.googleapis.com/session.SessionBinding",
			Id:   sessionBindingID,
		})
		if databroker.IsNotFound(err) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		_, err = storage.DeleteDataBrokerRecord(s.env.Context(), dbClient,
			"type.googleapis.com/session.SessionBinding", sessionBindingID)

		s.Require().NoError(err)
		select {
		case err := <-errC:
			s.ErrorContains(err, "Permission Denied")
		case <-time.After(10 * time.Second):
			s.Fail("timed out waiting for session to be revoked")
		}
		return
	}
}

func (s *SSHTestSuite) TestDirectTcpipSession() {
	s.start(
		[]RouteOptions{
			{
				Name: "route1",
				PPLTemplate: `
allow:
  and:
    - email:
        in:
          - "route1-user1@example.com"
          - "route1-user2@example.com"
          - "route1-user3@example.com"
          - "route1-user4@example.com"
          - "route1-user5@example.com"
`,
			},
			{
				Name: "route2",
				PPLTemplate: `
allow:
  and:
    - email:
        in:
          - "route2-user1@example.com"
          - "route2-user2@example.com"
          - "route2-user3@example.com"
    - ssh_username:
        is: notdemo
`,
			},
		},
		// Tell the upstream to only allow access to this user's public key instead
		// of trusting pomerium's user ca key
		WithSSHUpstreamOptions(
			upstreams.WithAuthorizedKey(s.lookupUser("route1-user1@example.com").SSHKey.PublicKey(), "demo"),
			upstreams.WithAuthorizedKey(s.lookupUser("route1-user2@example.com").SSHKey.PublicKey(), "demo"),
			upstreams.WithAuthorizedKey(s.lookupUser("route1-user3@example.com").SSHKey.PublicKey(), "demo"),
			upstreams.WithAuthorizedKey(s.lookupUser("route1-user4@example.com").SSHKey.PublicKey(), "demo"),

			upstreams.WithAuthorizedKey(s.lookupUser("route2-user2@example.com").SSHKey.PublicKey(), "demo"),
			upstreams.WithAuthorizedKey(s.lookupUser("route2-user3@example.com").SSHKey.PublicKey(), "demo"),
		),
	)

	s.Run("invalid non-direct connection", func() {
		_, err := s.upstream.Dial(s.newClientConfig("demo", "route1", "route1-user1@example.com"))
		s.ErrorContains(err, "Permission Denied")
	})

	s.Run("invalid user in dest addr", func() {
		client, err := s.upstream.Dial(s.newClientConfig("demo", "", "route1-user2@example.com"))
		s.Require().NoError(err)
		defer client.Close()

		_, _, err = client.OpenChannel("direct-tcpip", gossh.Marshal(ssh.ChannelOpenDirectMsg{
			DestAddr: "demo@route1",
			SrcAddr:  "127.0.0.1",
		}))
		s.ErrorContains(err, "access denied{via_upstream}")
	})
	s.Run("ok", func() {
		client, err := s.upstream.Dial(s.newClientConfig("demo", "", "route1-user3@example.com"))
		s.Require().NoError(err)
		defer client.Close()

		channel, requestsC, err := client.OpenChannel("direct-tcpip", gossh.Marshal(ssh.ChannelOpenDirectMsg{
			DestAddr: "route1",
			SrcAddr:  "127.0.0.1",
		}))
		s.Require().NoError(err)
		go gossh.DiscardRequests(requestsC)
		defer channel.Close()

		clientConn, newChannel, requests, err := gossh.NewClientConn(upstreams.NewRWConn(channel, channel), "", &gossh.ClientConfig{
			User: "demo",
			Auth: []gossh.AuthMethod{
				gossh.PublicKeys(s.lookupUser("route1-user3@example.com").SSHKey),
			},
			HostKeyCallback: gossh.FixedHostKey(newPublicKey(s.T(), s.UpstreamHostKey.Public())),
		})
		s.Require().NoError(err)
		directClient := gossh.NewClient(clientConn, newChannel, requests)

		VerifyWorkingShell(s.T(), directClient)
	})

	s.Run("direct-tcpip ssh_username swap", func() {
		// There is nothing stopping a client from passing the ssh_username criteria
		// check on the initial connection, then swapping to a different username
		// for the nested connection. Pomerium cannot read the nested connection so
		// there's no way to apply policy rules there. However, in this mode the
		// downstream client must authorize directly with the real upstream anyway,
		// so if they can log in then they really are authorized no matter what.
		//
		// For this reason, it is not particularly useful to use the ssh_username
		// criteria for routes intended to be used in jump-host mode.

		client, err := s.upstream.Dial(s.newClientConfig("demo", "", "route1-user4@example.com"))
		s.Require().NoError(err)
		defer client.Close()

		channel, requestsC, err := client.OpenChannel("direct-tcpip", gossh.Marshal(ssh.ChannelOpenDirectMsg{
			DestAddr: "route1",
			SrcAddr:  "127.0.0.1",
		}))
		s.Require().NoError(err)
		go gossh.DiscardRequests(requestsC)
		defer channel.Close()

		clientConn, newChannel, requests, err := gossh.NewClientConn(upstreams.NewRWConn(channel, channel), "", &gossh.ClientConfig{
			User: "demo",
			Auth: []gossh.AuthMethod{
				gossh.PublicKeys(s.lookupUser("route1-user4@example.com").SSHKey),
			},
			HostKeyCallback: gossh.FixedHostKey(newPublicKey(s.T(), s.UpstreamHostKey.Public())),
		})
		s.Require().NoError(err)
		directClient := gossh.NewClient(clientConn, newChannel, requests)

		VerifyWorkingShell(s.T(), directClient)
	})

	s.Run("authorized by pomerium, but public key not allowed by upstream", func() {
		// user5's public key isn't added to the upstream server
		client, err := s.upstream.Dial(s.newClientConfig("demo", "", "route1-user5@example.com"))
		s.Require().NoError(err)
		defer client.Close()

		channel, requestsC, err := client.OpenChannel("direct-tcpip", gossh.Marshal(ssh.ChannelOpenDirectMsg{
			DestAddr: "route1",
			SrcAddr:  "127.0.0.1",
		}))
		s.Require().NoError(err)
		go gossh.DiscardRequests(requestsC)
		defer channel.Close()

		_, _, _, err = gossh.NewClientConn(upstreams.NewRWConn(channel, channel), "", &gossh.ClientConfig{
			User: "demo",
			Auth: []gossh.AuthMethod{
				gossh.PublicKeys(s.lookupUser("route1-user5@example.com").SSHKey),
			},
			HostKeyCallback: gossh.FixedHostKey(newPublicKey(s.T(), s.UpstreamHostKey.Public())),
		})
		if !future {
			s.ErrorContains(err, "ssh: unable to authenticate, attempted methods [none publickey], no supported methods remain")
		} else {
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		}
	})

	s.Run("unauthorized by ssh_username", func() {
		client, err := s.upstream.Dial(s.newClientConfig("demo", "", "route2-user1@example.com"))
		s.Require().NoError(err)
		defer client.Close()

		direct := ssh.ChannelOpenDirectMsg{
			DestAddr: "route2",
			SrcAddr:  "127.0.0.1",
		}
		_, _, err = client.OpenChannel("direct-tcpip", gossh.Marshal(direct))
		// note: this error comes from the go ssh client
		s.ErrorContains(err, "Permission Denied")
	})

	s.Run("authorized by pomerium, but username not allowed by upstream", func() {
		client, err := s.upstream.Dial(s.newClientConfig("notdemo", "", "route2-user2@example.com"))
		s.Require().NoError(err)
		defer client.Close()

		channel, requestsC, err := client.OpenChannel("direct-tcpip", gossh.Marshal(ssh.ChannelOpenDirectMsg{
			DestAddr: "route2",
			SrcAddr:  "127.0.0.1",
		}))
		s.Require().NoError(err)
		go gossh.DiscardRequests(requestsC)
		defer channel.Close()

		_, _, _, err = gossh.NewClientConn(upstreams.NewRWConn(channel, channel), "", &gossh.ClientConfig{
			User: "notdemo",
			Auth: []gossh.AuthMethod{
				gossh.PublicKeys(s.lookupUser("route2-user2@example.com").SSHKey),
			},
			HostKeyCallback: gossh.FixedHostKey(newPublicKey(s.T(), s.UpstreamHostKey.Public())),
		})
		if !future {
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailedNoMethodsRemain)
		} else {
			s.ErrorContains(err, sshErrMsgPublicKeyAuthFailed)
		}
	})

	s.Run("disallow multiple sessions", func() {
		client, err := s.upstream.Dial(s.newClientConfig("notdemo", "", "route2-user3@example.com"))
		s.Require().NoError(err)
		defer client.Close()

		channel1, requestsC1, err := client.OpenChannel("direct-tcpip", gossh.Marshal(ssh.ChannelOpenDirectMsg{
			DestAddr: "route2",
			SrcAddr:  "127.0.0.1",
		}))
		s.Require().NoError(err)
		go gossh.DiscardRequests(requestsC1)
		defer channel1.Close()

		clientConn1, newChannel1, requests1, err := gossh.NewClientConn(upstreams.NewRWConn(channel1, channel1), "", &gossh.ClientConfig{
			User: "demo",
			Auth: []gossh.AuthMethod{
				gossh.PublicKeys(s.lookupUser("route2-user3@example.com").SSHKey),
			},
			HostKeyCallback: gossh.FixedHostKey(newPublicKey(s.T(), s.UpstreamHostKey.Public())),
		})
		s.Require().NoError(err)
		directClient1 := gossh.NewClient(clientConn1, newChannel1, requests1)

		VerifyWorkingShell(s.T(), directClient1)

		// Attempting to open a second channel after the handoff will error. The
		// only allowed messages are ChannelData (containing the encapsulated
		// connection traffic) and ChannelClose/EOF
		_, _, err = client.OpenChannel("direct-tcpip", gossh.Marshal(ssh.ChannelOpenDirectMsg{
			DestAddr: "route2",
			SrcAddr:  "127.0.0.1",
		}))
		s.Require().Error(err)

		// The above channel open attempt will kill the entire connection.
		stop := time.AfterFunc(5*time.Second, func() {
			s.Fail("timed out waiting for connection to close")
			client.Close()
		})
		err = client.Wait()
		stop.Stop()
		s.Require().ErrorContains(err, "EOF")
	})
}

func (s *SSHTestSuite) TestDirectTcpipDisabled() {
	user1 := s.lookupUser("route1-user1@example.com")

	s.start(
		[]RouteOptions{
			{
				Name: "route1",
				PPLTemplate: `
allow:
  and:
    - email:
        is: "route1-user1@example.com"
`,
			},
		},
		WithSSHUpstreamOptions(upstreams.WithAuthorizedKey(user1.SSHKey.PublicKey(), "demo")),
		WithEnableDirectTcpip(false),
	)

	client, err := s.upstream.Dial(s.newClientConfig("demo", "", user1.Email))
	s.Require().NoError(err)
	defer client.Close()

	direct := ssh.ChannelOpenDirectMsg{
		DestAddr: "route1",
		SrcAddr:  "127.0.0.1",
	}
	_, _, err = client.OpenChannel("direct-tcpip", gossh.Marshal(direct))
	s.ErrorContains(err, "direct-tcpip channels are not enabled")
}

func (s *SSHTestSuite) TestLoginLogout() {
	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "route1-user1@example.com"
`,
		},
	})

	client, err := s.upstream.Dial(s.newClientConfig("route1-user1", "", "route1-user1@example.com"))
	s.Require().NoError(err)
	defer client.Close()

	sess, err := client.NewSession()
	s.Require().NoError(err)
	defer sess.Close()

	output, err := sess.CombinedOutput("logout")
	s.Require().NoError(err)
	s.Equal("Logged out successfully\n", string(output))
}

func (s *SSHTestSuite) TestWhoami() {
	s.start([]RouteOptions{})

	client, err := s.upstream.Dial(s.newClientConfig("userA", "", "userA@example.com"))
	s.Require().NoError(err)
	defer client.Close()

	sess, err := client.NewSession()
	s.Require().NoError(err)
	defer sess.Close()

	output, err := sess.CombinedOutput("whoami")
	s.Require().NoError(err)
	s.Regexp(`
User ID:    .*
Session ID: .+
Expires at: .* \(in \d+h\d+m\d+s\)
Claims:
  aud: "CLIENT_ID"
  email: "userA@example.com"
  exp: .* \(in \d+h\d+m\d+s\)
  family_name: ""
  given_name: ""
  iat: .* \(\d+s ago\)
  iss: "https://mock-idp\..*"
  name: ""
  sub: ".*"
`[1:], string(output))
}

func (s *SSHTestSuite) TestRateLimitService() {
	ctrl := gomock.NewController(s.T())
	rls := NewMockRateLimitServiceServer(ctrl)
	rls.EXPECT().ShouldRateLimit(gomock.Any(), gomock.Any()).Times(1).DoAndReturn(
		func(_ context.Context, req *envoy_service_ratelimit_v3.RateLimitRequest) (*envoy_service_ratelimit_v3.RateLimitResponse, error) {
			return &envoy_service_ratelimit_v3.RateLimitResponse{
				OverallCode: envoy_service_ratelimit_v3.RateLimitResponse_OK,
				Statuses:    ratelimit.MakeResponse(envoy_service_ratelimit_v3.RateLimitResponse_OK, len(req.Descriptors)),
			}, nil
		},
	)
	rls.EXPECT().ShouldRateLimit(gomock.Any(), gomock.Any()).Times(1).DoAndReturn(
		func(_ context.Context, req *envoy_service_ratelimit_v3.RateLimitRequest) (*envoy_service_ratelimit_v3.RateLimitResponse, error) {
			return &envoy_service_ratelimit_v3.RateLimitResponse{
				OverallCode: envoy_service_ratelimit_v3.RateLimitResponse_OVER_LIMIT,
				Statuses:    ratelimit.MakeResponse(envoy_service_ratelimit_v3.RateLimitResponse_OVER_LIMIT, len(req.Descriptors)),
			}, nil
		},
	)

	s.env.AddOption(pomerium.WithAuthorizeServerOptions(
		authorize.WithRateLimitServer(rls),
	))

	s.start([]RouteOptions{
		{
			Name: "route1",
			PPLTemplate: `
allow:
  and:
    - email:
        is: "route1-user1@example.com"
`,
		},
	})

	cc := s.newClientConfig("route1-user1", "route1", "route1-user1@example.com")
	client1, err := s.upstream.Dial(cc)
	s.Require().NoError(err)
	defer client1.Close()

	VerifyWorkingShell(s.T(), client1)

	_, err = s.upstream.Dial(cc)
	s.Require().Error(err)
	s.ErrorContains(err, "handshake failed")
}

func createIdpUsers(publicKeyType PublicKeyType) []IdpUserOptions {
	idpUsers := []IdpUserOptions{}
	// `route[1-30]-user[1-10]@example.com`
	// `route[1-30]-certuser[1-10]@example.com`
	// Use these when testing access to a specific route
	for r := 1; r <= idpUserMaxRoutes; r++ {
		for u := 1; u <= idpUserMaxUsers; u++ {
			idpUsers = append(
				idpUsers,
				IdpUserOptions{
					Email: fmt.Sprintf("route%d-user%d@example.com", r, u),
					Claims: map[string]any{
						"user": fmt.Sprintf("route%d-user%d", r, u),
					},
					PublicKeyType: publicKeyType,
				},
				IdpUserOptions{
					Email: fmt.Sprintf("route%d-certuser%d@example.com", r, u),
					Claims: map[string]any{
						"user": fmt.Sprintf("route%d-certuser%d", r, u),
					},
					PublicKeyType: publicKeyType,
				},
			)
		}
	}
	// `user[A-Z]@example.com`
	// `certuser[A-Z]@example.com`
	// Use these when testing access across multiple routes, or to the internal CLI
	for i := 'A'; i <= 'Z'; i++ {
		idpUsers = append(
			idpUsers,
			IdpUserOptions{
				Email: fmt.Sprintf("user%c@example.com", i),
				Claims: map[string]any{
					"user": fmt.Sprintf("user%c", i),
				},
				PublicKeyType: publicKeyType,
			},
			IdpUserOptions{
				Email: fmt.Sprintf("certuser%c@example.com", i),
				Claims: map[string]any{
					"user": fmt.Sprintf("certuser%c", i),
				},
				PublicKeyType: publicKeyType,
			},
		)
	}
	return idpUsers
}

func TestSSH(t *testing.T) {
	suite.Run(t, &SSHTestSuite{
		Opts: SSHTestSuiteOptions{
			IdpUsers: createIdpUsers(Regular),
		},
	})
}

type echoShell struct {
	t *testing.T
}

func (sh echoShell) handleConnection(_ *gossh.ServerConn, chans <-chan gossh.NewChannel, reqs <-chan *gossh.Request) {
	var wg sync.WaitGroup
	defer wg.Wait()

	// Reject any global requests from the client.
	wg.Go(func() {
		gossh.DiscardRequests(reqs)
	})

	// Accept shell session requests.
	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(gossh.UnknownChannelType, "unknown channel type")
			continue
		}
		channel, requests, err := newChannel.Accept()
		require.NoError(sh.t, err, "echoShell: couldn't accept channel")

		// Acknowledge a 'shell' request.
		wg.Add(1)
		go func(in <-chan *gossh.Request) {
			for req := range in {
				req.Reply(req.Type == "shell", nil)
			}
			wg.Done()
		}(requests)

		// Simulate a terminal that echoes all input lines.
		term := term.NewTerminal(channel, "> ")

		wg.Add(1)
		go func() {
			defer func() {
				channel.Close()
				wg.Done()
			}()
			for {
				line, err := term.ReadLine()
				if errors.Is(err, io.EOF) {
					break
				}
				require.NoError(sh.t, err, "echoShell: couldn't read line")
				reply := append([]byte(line), '\n')
				_, err = term.Write(reply)
				require.NoError(sh.t, err, "echoShell: couldn't write line")
			}
			channel.SendRequest("exit-status", false, make([]byte, 4) /* uint32 0 */)
		}()
	}
}
