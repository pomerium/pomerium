package evaluator

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/storage"
)

func Test_getClientCertificateInfo(t *testing.T) {
	t.Parallel()

	const leafPEM = `-----BEGIN CERTIFICATE-----
MIIBZTCCAQugAwIBAgICEAEwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAxMPSW50ZXJt
ZWRpYXRlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMB8x
HTAbBgNVBAMTFENsaWVudCBjZXJ0aWZpY2F0ZSAxMFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAESly1cwEbcxaJBl6qAhrX1k7vejTFNE2dEbrTMpUYMl86GEWdsDYN
KSa/1wZCowPy82gPGjfAU90odkqJOusCQqM4MDYwEwYDVR0lBAwwCgYIKwYBBQUH
AwIwHwYDVR0jBBgwFoAU6Qb7nEl2XHKpf/QLL6PENsHFqbowCgYIKoZIzj0EAwID
SAAwRQIgXREMUz81pYwJCMLGcV0ApaXIUap1V5n1N4VhyAGxGLYCIQC8p/LwoSgu
71H3/nCi5MxsECsvVtsmHIfwXt0wulQ1TA==
-----END CERTIFICATE-----
`
	const intermediatePEM = `-----BEGIN CERTIFICATE-----
MIIBYzCCAQigAwIBAgICEAEwCgYIKoZIzj0EAwIwEjEQMA4GA1UEAxMHUm9vdCBD
QTAiGA8wMDAxMDEwMTAwMDAwMFoYDzAwMDEwMTAxMDAwMDAwWjAaMRgwFgYDVQQD
Ew9JbnRlcm1lZGlhdGUgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATYaTr9
uH4LpEp541/2SlKrdQZwNns+NHY/ftm++NhMDUn+izzNbPZ5aPT6VBs4Q6vbgfkK
kDaBpaKzb+uOT+o1o0IwQDAdBgNVHQ4EFgQU6Qb7nEl2XHKpf/QLL6PENsHFqbow
HwYDVR0jBBgwFoAUiQ3r61y+vxDn6PMWZrpISr67HiQwCgYIKoZIzj0EAwIDSQAw
RgIhAMvdURs28uib2QwSMnqJjKasMb30yrSJvTiSU+lcg97/AiEA+6GpioM0c221
n/XNKVYEkPmeXHRoz9ZuVDnSfXKJoHE=
-----END CERTIFICATE-----
`
	const rootPEM = `-----BEGIN CERTIFICATE-----
MIIBNzCB36ADAgECAgIQADAKBggqhkjOPQQDAjASMRAwDgYDVQQDEwdSb290IENB
MCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBIxEDAOBgNVBAMT
B1Jvb3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS6q0mTvm29xasq7Lwk
aRGb2S/LkQFsAwaCXohSNvonCQHRMCRvA1IrQGk/oyBS5qrDoD9/7xkcVYHuTv5D
CbtuoyEwHzAdBgNVHQ4EFgQUiQ3r61y+vxDn6PMWZrpISr67HiQwCgYIKoZIzj0E
AwIDRwAwRAIgF1ux0ridbN+bo0E3TTcNY8Xfva7yquYRMmEkfbGvSb0CIDqK80B+
fYCZHo3CID0gRSemaQ/jYMgyeBFrHIr6icZh
-----END CERTIFICATE-----
`

	cases := []struct {
		label       string
		presented   bool
		chain       string
		expected    ClientCertificateInfo
		expectedLog string
	}{
		{
			"not presented",
			false,
			"",
			ClientCertificateInfo{},
			"",
		},
		{
			"presented",
			true,
			url.QueryEscape(leafPEM),
			ClientCertificateInfo{
				Presented: true,
				Leaf:      leafPEM,
			},
			"",
		},
		{
			"presented with intermediates",
			true,
			url.QueryEscape(leafPEM + intermediatePEM + rootPEM),
			ClientCertificateInfo{
				Presented:     true,
				Leaf:          leafPEM,
				Intermediates: intermediatePEM + rootPEM,
			},
			"",
		},
		{
			"invalid chain URL encoding",
			false,
			"invalid%URL%encoding",
			ClientCertificateInfo{},
			`{"chain":"invalid%URL%encoding","error":"invalid URL escape \"%UR\"","level":"error","message":"received unexpected client certificate \"chain\" value"}`,
		},
		{
			"invalid chain PEM encoding",
			true,
			"not valid PEM data",
			ClientCertificateInfo{
				Presented: true,
			},
			`{"chain":"not valid PEM data","level":"error","message":"received unexpected client certificate \"chain\" value (no PEM block found)"}`,
		},
	}

	ctx := t.Context()
	for i := range cases {
		c := &cases[i]
		t.Run(c.label, func(t *testing.T) {
			t.Parallel()

			metadata := &structpb.Struct{
				Fields: map[string]*structpb.Value{
					"presented": structpb.NewBoolValue(c.presented),
					"chain":     structpb.NewStringValue(c.chain),
				},
			}
			var info ClientCertificateInfo
			logOutput := log.CaptureOutput(ctx, func(ctx context.Context) {
				info = getClientCertificateInfo(ctx, metadata)
			})
			assert.Equal(t, c.expected, info)
			assert.Contains(t, logOutput, c.expectedLog)
		})
	}
}

func TestEvaluator(t *testing.T) {
	t.Parallel()

	signingKey, err := cryptutil.NewSigningKey()
	require.NoError(t, err)
	encodedSigningKey, err := cryptutil.EncodePrivateKey(signingKey)
	require.NoError(t, err)
	privateJWK, err := cryptutil.PrivateJWKFromBytes(encodedSigningKey)
	require.NoError(t, err)

	eval := func(t *testing.T, options []Option, data []proto.Message, req *Request) (*Result, error) {
		ctx := t.Context()
		ctx = storage.WithQuerier(ctx, storage.NewStaticQuerier(data...))
		store := store.New()
		store.UpdateJWTClaimHeaders(config.NewJWTClaimHeaders("email", "groups", "user", "CUSTOM_KEY"))
		store.UpdateSigningKey(privateJWK)
		e, err := New(ctx, telemetry.NewNoopProvider(), store, nil, options...)
		require.NoError(t, err)
		return e.Evaluate(ctx, req)
	}

	k8sPolicy := &config.Policy{
		To:                               config.WeightedURLs{{URL: *mustParseURL("https://to2.example.com")}},
		AllowPublicUnauthenticatedAccess: true,
		KubernetesServiceAccountToken:    "KUBERNETES",
	}
	gcpPolicy := &config.Policy{
		To:                               config.WeightedURLs{{URL: *mustParseURL("https://to3.example.com")}},
		AllowPublicUnauthenticatedAccess: true,
		EnableGoogleCloudServerlessAuthentication: true,
	}
	emailPolicy := &config.Policy{
		To:           config.WeightedURLs{{URL: *mustParseURL("https://to4.example.com")}},
		AllowedUsers: []string{"a@example.com"},
	}
	subPolicy := &config.Policy{
		To: config.WeightedURLs{{URL: *mustParseURL("https://to5.example.com")}},
		SubPolicies: []config.SubPolicy{
			{AllowedUsers: []string{"a@example.com"}},
		},
	}
	userIDPolicy := &config.Policy{
		To:           config.WeightedURLs{{URL: *mustParseURL("https://to6.example.com")}},
		AllowedUsers: []string{"user1"},
	}
	domainPolicy := &config.Policy{
		To:             config.WeightedURLs{{URL: *mustParseURL("https://to7.example.com")}},
		AllowedDomains: []string{"example.com"},
	}
	getPolicy := &config.Policy{
		To: config.WeightedURLs{{URL: *mustParseURL("https://to9.example.com")}},
		Policy: &config.PPLPolicy{
			Policy: &parser.Policy{
				Rules: []parser.Rule{{
					Action: parser.ActionAllow,
					Or: []parser.Criterion{{
						Name: "http_method", Data: parser.Object{"is": parser.String(http.MethodGet)},
					}},
				}},
			},
		},
	}
	mcpPolicy := &config.Policy{
		To:  config.WeightedURLs{{URL: *mustParseURL("https://to13.example.com")}},
		MCP: &config.MCP{},
		Policy: &config.PPLPolicy{
			Policy: &parser.Policy{
				Rules: []parser.Rule{{
					Action: parser.ActionAllow,
					And: []parser.Criterion{
						{Name: "mcp_tool", Data: parser.Object{"is": parser.String("tool_name")}},
						{Name: "email", Data: parser.Object{"is": parser.String("a@example.com")}},
					},
				}},
			},
		},
	}
	policies := []*config.Policy{k8sPolicy, gcpPolicy, emailPolicy, subPolicy, userIDPolicy, domainPolicy, getPolicy, mcpPolicy}
	options := []Option{
		WithAuthenticateURL("https://authn.example.com"),
		WithPolicies(policies),
	}

	t.Run("identity_headers", func(t *testing.T) {
		t.Run("kubernetes", func(t *testing.T) {
			res, err := eval(t, options, []proto.Message{
				&session.Session{Id: "session1", UserId: "user1"},
				&user.User{Id: "user1", Email: "a@example.com"},
			}, &Request{
				Policy:  k8sPolicy,
				Session: RequestSession{ID: "session1"},
				HTTP:    RequestHTTP{Method: http.MethodGet, URL: "https://from.example.com"},
			})
			require.NoError(t, err)
			assert.Equal(t, "a@example.com", res.DynamicMetadata["pomerium_impersonate_user"].GetStringValue())
		})
		t.Run("google_cloud_serverless", func(t *testing.T) {
			withMockGCP(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJleGFtcGxlIn0.signature"))
			})

			res, err := eval(t, options, []proto.Message{
				&session.Session{Id: "session1", UserId: "user1"},
				&user.User{Id: "user1", Email: "a@example.com"},
			}, &Request{
				Policy:  gcpPolicy,
				Session: RequestSession{ID: "session1"},
				HTTP:    RequestHTTP{Method: http.MethodGet, URL: "https://from.example.com"},
			})
			require.NoError(t, err)
			assert.NotEmpty(t, res.Headers.Get("X-Serverless-Authorization"))
		})
	})
	t.Run("email allowed sub", func(t *testing.T) {
		res, err := eval(t, options, []proto.Message{
			&session.Session{Id: "session1", UserId: "user1"},
			&user.User{Id: "user1", Email: "a@example.com"},
		}, &Request{
			Policy:  subPolicy,
			Session: RequestSession{ID: "session1"},
			HTTP:    RequestHTTP{Method: http.MethodGet, URL: "https://from.example.com"},
		})
		require.NoError(t, err)
		assert.True(t, res.Allow.Value)
	})
	t.Run("user id allowed", func(t *testing.T) {
		res, err := eval(t, options, []proto.Message{
			&session.Session{Id: "session1", UserId: "user1"},
			&user.User{Id: "user1", Email: "a@example.com"},
		}, &Request{
			Policy:  userIDPolicy,
			Session: RequestSession{ID: "session1"},
			HTTP:    RequestHTTP{Method: http.MethodGet, URL: "https://from.example.com"},
		})
		require.NoError(t, err)
		assert.True(t, res.Allow.Value)
	})
	t.Run("impersonate", func(t *testing.T) {
		data := []proto.Message{
			&session.Session{Id: "session1", UserId: "user1"},
			&session.Session{Id: "session2", UserId: "user2", ImpersonateSessionId: new("session1")},
			&user.User{Id: "user1", Email: "a@example.com"},
		}
		for _, tc := range []struct {
			name   string
			policy *config.Policy
		}{
			{"email", emailPolicy},
			{"domain", domainPolicy},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res, err := eval(t, options, data, &Request{
					Policy:  tc.policy,
					Session: RequestSession{ID: "session2"},
					HTTP:    RequestHTTP{Method: http.MethodGet, URL: "https://from.example.com"},
				})
				require.NoError(t, err)
				assert.True(t, res.Allow.Value)
			})
		}
	})
	t.Run("carry over assertion header issued by pomerium", func(t *testing.T) {
		options := append([]Option(nil), options...)
		options = append(options, WithSigningKey(encodedSigningKey))

		req := func(headers map[string]string) *Request {
			return &Request{
				Policy:  getPolicy,
				Session: RequestSession{ID: "session1"},
				HTTP: RequestHTTP{
					Method:  http.MethodGet,
					URL:     "https://from.example.com",
					Headers: headers,
				},
			}
		}
		data := []proto.Message{
			&session.Session{Id: "session1", UserId: "user1"},
			&user.User{Id: "user1"},
		}
		res, err := eval(t, options, data, req(nil))
		require.NoError(t, err)
		issued := res.Headers.Get(httputil.HeaderPomeriumJWTAssertion)
		require.NotEmpty(t, issued)

		res, err = eval(t, options, data, req(map[string]string{
			httputil.CanonicalHeaderKey(httputil.HeaderPomeriumJWTAssertion): issued,
		}))
		require.NoError(t, err)
		assert.Equal(t, issued, res.Headers.Get(httputil.HeaderPomeriumJWTAssertionFor))
	})
	t.Run("mcp", func(t *testing.T) {
		t.Run("allowed tool name", func(t *testing.T) {
			res, err := eval(t, options, []proto.Message{
				&session.Session{Id: "session1", UserId: "user1"},
				&user.User{Id: "user1", Email: "a@example.com"},
			}, &Request{
				Policy:  mcpPolicy,
				Session: RequestSession{ID: "session1"},
				HTTP:    RequestHTTP{Method: http.MethodGet, URL: "https://from.example.com"},
				MCP: RequestMCP{
					Method:   "tools/call",
					ToolCall: &RequestMCPToolCall{Name: "tool_name"},
				},
			})
			require.NoError(t, err)
			assert.True(t, res.Allow.Value)
			assert.False(t, res.Deny.Value)
		})
	})
	t.Run("client certificates", func(t *testing.T) {
		encodedCA := base64.StdEncoding.EncodeToString([]byte(testCA))
		perPolicyCA := &config.Policy{
			To:                    singleToURL("https://mtls-policy.example.com"),
			TLSDownstreamClientCA: encodedCA,
		}
		globalCAPolicy := &config.Policy{
			To: singleToURL("https://mtls-global.example.com"),
		}
		explicitRulePolicy := &config.Policy{
			To: singleToURL("https://mtls-explicit.example.com"),
			Policy: &config.PPLPolicy{
				Policy: &parser.Policy{
					Rules: []parser.Rule{{
						Action: parser.ActionDeny,
						Or: []parser.Criterion{{
							Name: "invalid_client_certificate",
							Data: parser.Boolean(true),
						}},
					}},
				},
			},
		}
		allowInvalidPolicy := &config.Policy{
			To: singleToURL("https://mtls-allow-invalid.example.com"),
			Policy: &config.PPLPolicy{
				Policy: &parser.Policy{
					Rules: []parser.Rule{{
						Action: parser.ActionAllow,
						Or: []parser.Criterion{{
							Name: "invalid_client_certificate",
							Data: parser.Boolean(true),
						}},
					}},
				},
			},
		}

		for _, tc := range []struct {
			name      string
			policy    *config.Policy
			opts      []Option
			presented bool
			cert      string
			wantAllow RuleResult
			wantDeny  RuleResult
		}{
			{
				name:      "per-policy CA rejects missing cert",
				policy:    perPolicyCA,
				opts:      []Option{WithAddDefaultClientCertificateRule(true)},
				presented: false,
				wantDeny:  NewRuleResult(true, criteria.ReasonClientCertificateRequired),
			},
			{
				name:      "per-policy CA rejects untrusted cert",
				policy:    perPolicyCA,
				opts:      []Option{WithAddDefaultClientCertificateRule(true)},
				presented: true,
				cert:      testUntrustedCert,
				wantDeny:  NewRuleResult(true, criteria.ReasonInvalidClientCertificate),
			},
			{
				name:      "per-policy CA accepts valid cert",
				policy:    perPolicyCA,
				opts:      []Option{WithAddDefaultClientCertificateRule(true)},
				presented: true,
				cert:      testValidCert,
			},
			{
				name:      "global CA rejects missing cert",
				policy:    globalCAPolicy,
				opts:      []Option{WithClientCA([]byte(testCA)), WithAddDefaultClientCertificateRule(true)},
				presented: false,
				wantDeny:  NewRuleResult(true, criteria.ReasonClientCertificateRequired),
			},
			{
				name:      "global CA rejects untrusted cert",
				policy:    globalCAPolicy,
				opts:      []Option{WithClientCA([]byte(testCA)), WithAddDefaultClientCertificateRule(true)},
				presented: true,
				cert:      testUntrustedCert,
				wantDeny:  NewRuleResult(true, criteria.ReasonInvalidClientCertificate),
			},
			{
				name:      "global CA accepts valid cert",
				policy:    globalCAPolicy,
				opts:      []Option{WithClientCA([]byte(testCA)), WithAddDefaultClientCertificateRule(true)},
				presented: true,
				cert:      testValidCert,
			},
			{
				name:      "explicit invalid_client_certificate rule rejects untrusted cert",
				policy:    explicitRulePolicy,
				opts:      []Option{WithClientCA([]byte(testCA)), WithAddDefaultClientCertificateRule(false)},
				presented: true,
				cert:      testUntrustedCert,
				wantDeny:  NewRuleResult(true, criteria.ReasonInvalidClientCertificate),
			},
			{
				name:      "explicit invalid_client_certificate allow rule accepts untrusted cert",
				policy:    allowInvalidPolicy,
				opts:      []Option{WithClientCA([]byte(testCA)), WithAddDefaultClientCertificateRule(false)},
				presented: true,
				cert:      testUntrustedCert,
				wantAllow: NewRuleResult(true, criteria.ReasonInvalidClientCertificate),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				evalOpts := append([]Option{WithPolicies([]*config.Policy{tc.policy})}, tc.opts...)
				res, err := eval(t, evalOpts, nil, &Request{
					Policy: tc.policy,
					HTTP: RequestHTTP{
						Method: http.MethodGet,
						URL:    "https://from.example.com",
						ClientCertificate: ClientCertificateInfo{
							Presented: tc.presented,
							Leaf:      tc.cert,
						},
					},
				})
				require.NoError(t, err)
				if tc.wantAllow.Value {
					assert.Equal(t, tc.wantAllow, res.Allow)
				}
				if tc.wantDeny.Value {
					assert.Equal(t, tc.wantDeny, res.Deny)
				} else {
					assert.False(t, res.Deny.Value)
				}
			})
		}
	})
}

func TestEvaluator_EvaluateInternal(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	store := store.New()
	evaluator, err := New(ctx, telemetry.NewNoopProvider(), store, nil)
	require.NoError(t, err)

	// Internal paths that do not require login.
	for _, path := range []string{
		"/.pomerium/",
		"/.pomerium/device-enrolled",
		"/.pomerium/sign_out",
	} {
		t.Run(path, func(t *testing.T) {
			req := Request{
				IsInternal: true,
				HTTP: RequestHTTP{
					Path: path,
				},
			}
			result, err := evaluator.Evaluate(ctx, &req)
			require.NoError(t, err)
			assert.Equal(t, RuleResult{
				Value:          true,
				Reasons:        criteria.NewReasons(criteria.ReasonPomeriumRoute),
				AdditionalData: map[string]any{},
			}, result.Allow)
			assert.Equal(t, RuleResult{}, result.Deny)
		})
	}

	// Internal paths that do require login.
	for _, path := range []string{
		"/.pomerium/jwt",
		"/.pomerium/user",
		"/.pomerium/webauthn",
		"/.pomerium/mcp/client/oauth/callback",
		"/.pomerium/mcp/routes",
		"/.pomerium/mcp/routes/disconnect",
		"/.pomerium/mcp/routes/refresh",
	} {
		t.Run(path, func(t *testing.T) {
			req := Request{
				IsInternal: true,
				HTTP: RequestHTTP{
					Path: path,
				},
			}
			result, err := evaluator.Evaluate(ctx, &req)
			require.NoError(t, err)
			assert.Equal(t, RuleResult{
				Value:          false,
				Reasons:        criteria.NewReasons(criteria.ReasonUserUnauthenticated),
				AdditionalData: map[string]any{},
			}, result.Allow)
			assert.Equal(t, RuleResult{}, result.Deny)

			// Simulate a logged-in user by setting a non-empty session ID.
			req.Session.ID = "123456"
			result, err = evaluator.Evaluate(ctx, &req)
			require.NoError(t, err)
			assert.Equal(t, RuleResult{
				Value:          true,
				Reasons:        criteria.NewReasons(criteria.ReasonPomeriumRoute),
				AdditionalData: map[string]any{},
			}, result.Allow)
			assert.Equal(t, RuleResult{}, result.Deny)
		})
	}
}

func TestPolicyEvaluatorReuse(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	store := store.New()

	policies := []*config.Policy{
		{To: singleToURL("https://to1.example.com")},
		{To: singleToURL("https://to2.example.com")},
		{To: singleToURL("https://to3.example.com")},
		{To: singleToURL("https://to4.example.com")},
	}

	options := []Option{
		WithPolicies(policies),
	}

	initial, err := New(ctx, telemetry.NewNoopProvider(), store, nil, options...)
	require.NoError(t, err)

	assertPolicyEvaluatorReused := func(t *testing.T, e *Evaluator, p *config.Policy) {
		t.Helper()
		routeID, err := p.RouteID()
		require.NoError(t, err)
		p1 := initial.policyEvaluators[routeID]
		require.NotNil(t, p1)
		p2 := e.policyEvaluators[routeID]
		assert.Same(t, p1, p2, routeID)
	}

	assertPolicyEvaluatorUpdated := func(t *testing.T, e *Evaluator, p *config.Policy) {
		t.Helper()
		routeID, err := p.RouteID()
		require.NoError(t, err)
		p1 := initial.policyEvaluators[routeID]
		require.NotNil(t, p1)
		p2 := e.policyEvaluators[routeID]
		require.NotNil(t, p2)
		assert.NotSame(t, p1, p2, routeID)
	}

	// If the evaluatorConfig is identical, all of the policy evaluators should
	// be reused.
	t.Run("identical", func(t *testing.T) {
		e, err := New(ctx, telemetry.NewNoopProvider(), store, initial, options...)
		require.NoError(t, err)
		for i := range policies {
			assertPolicyEvaluatorReused(t, e, policies[i])
		}
	})

	assertNoneReused := func(t *testing.T, o Option) {
		e, err := New(ctx, telemetry.NewNoopProvider(), store, initial, append(options, o)...)
		require.NoError(t, err)
		for i := range policies {
			assertPolicyEvaluatorUpdated(t, e, policies[i])
		}
	}

	// If any of the evaluatorConfig fields besides the Policies change, no
	// policy evaluators should be reused.
	t.Run("ClientCA changed", func(t *testing.T) {
		assertNoneReused(t, WithClientCA([]byte("dummy-ca")))
	})
	t.Run("ClientCRL changed", func(t *testing.T) {
		assertNoneReused(t, WithClientCRL([]byte("dummy-crl")))
	})
	t.Run("AddDefaultClientCertificateRule changed", func(t *testing.T) {
		assertNoneReused(t, WithAddDefaultClientCertificateRule(true))
	})
	t.Run("ClientCertConstraints changed", func(t *testing.T) {
		assertNoneReused(t, WithClientCertConstraints(&ClientCertConstraints{MaxVerifyDepth: 3}))
	})
	t.Run("SigningKey changed", func(t *testing.T) {
		signingKey, err := cryptutil.NewSigningKey()
		require.NoError(t, err)
		encodedSigningKey, err := cryptutil.EncodePrivateKey(signingKey)
		require.NoError(t, err)
		assertNoneReused(t, WithSigningKey(encodedSigningKey))
	})
	t.Run("AuthenticateURL changed", func(t *testing.T) {
		assertNoneReused(t, WithAuthenticateURL("authenticate.example.com"))
	})
	t.Run("GoogleCloudServerlessAuthenticationServiceAccount changed", func(t *testing.T) {
		assertNoneReused(t, WithGoogleCloudServerlessAuthenticationServiceAccount("dummy-account"))
	})
	t.Run("JWTClaimsHeaders changed", func(t *testing.T) {
		assertNoneReused(t, WithJWTClaimsHeaders(config.JWTClaimHeaders{"dummy": "header"}))
	})
	t.Run("JWTGroupsFilter changed", func(t *testing.T) {
		assertNoneReused(t, WithJWTGroupsFilter(config.NewJWTGroupsFilter([]string{"group1", "group2"})))
	})

	// If some policies have changed, but the evaluatorConfig is otherwise
	// identical, only evaluators for the changed policies should be updated.
	t.Run("policies changed", func(t *testing.T) {
		// Make changes to some of the policies.
		newPolicies := []*config.Policy{
			{To: singleToURL("https://to1.example.com")},
			{
				To:           singleToURL("https://to2.example.com"),
				AllowedUsers: []string{"user-id-1"},
			}, // change just the policy itself
			{To: singleToURL("https://to3.example.com")},
			{To: singleToURL("https://foo.example.com"), // change route ID too
				AllowAnyAuthenticatedUser: true},
		}

		e, err := New(ctx, telemetry.NewNoopProvider(), store, initial, WithPolicies(newPolicies))
		require.NoError(t, err)

		// Only the first and the third policy evaluators should be reused.
		assertPolicyEvaluatorReused(t, e, newPolicies[0])
		assertPolicyEvaluatorUpdated(t, e, newPolicies[1])
		assertPolicyEvaluatorReused(t, e, newPolicies[2])

		// The last policy shouldn't correspond with any of the initial policy
		// evaluators.
		rid, err := newPolicies[3].RouteID()
		require.NoError(t, err)
		_, exists := initial.policyEvaluators[rid]
		assert.False(t, exists, "initial evaluator should not have a policy for route ID", rid)
		assert.NotNil(t, e.policyEvaluators[rid])
	})
}

func singleToURL(url string) config.WeightedURLs {
	return config.WeightedURLs{{URL: *mustParseURL(url)}}
}

func mustParseURL(str string) *url.URL {
	u, err := url.Parse(str)
	if err != nil {
		panic(err)
	}
	return u
}

func TestGetJWTAssertionKeys(t *testing.T) {
	t.Parallel()

	// A JWT signed with any key of a signing key bundle (e.g. during key
	// rotation) is accepted, as it is by verifiers using the JWKS endpoint.
	var bundle []byte
	var jwks []*jose.JSONWebKey
	for range 2 {
		k, err := cryptutil.NewSigningKey()
		require.NoError(t, err)
		encoded, err := cryptutil.EncodePrivateKey(k)
		require.NoError(t, err)
		jwk, err := cryptutil.PrivateJWKFromBytes(encoded)
		require.NoError(t, err)
		bundle = append(bundle, encoded...)
		jwks = append(jwks, jwk)
	}

	keys := getJWTAssertionKeys(t.Context(), getConfig(WithSigningKey(bundle)))
	require.Len(t, keys.Keys, 2)

	now := time.Now()
	for _, jwk := range jwks {
		rawJWT := signTestJWT(t, jwk, "user1", now.Add(time.Minute))
		assert.NoError(t, verifyJWTAssertion(rawJWT, keys, now))
	}

	// Without a signing key nothing verifies.
	keys = getJWTAssertionKeys(t.Context(), getConfig())
	assert.Empty(t, keys.Keys)
	assert.Error(t, verifyJWTAssertion(signTestJWT(t, jwks[0], "user1", now.Add(time.Minute)), keys, now))

	// With an invalid signing key nothing verifies.
	invalid := append(append([]byte(nil), bundle...), "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"...)
	keys = getJWTAssertionKeys(t.Context(), getConfig(WithSigningKey(invalid)))
	assert.Empty(t, keys.Keys)
	assert.Error(t, verifyJWTAssertion(signTestJWT(t, jwks[0], "user1", now.Add(time.Minute)), keys, now))
}
