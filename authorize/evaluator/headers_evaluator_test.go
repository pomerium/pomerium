package evaluator

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/open-policy-agent/opa/rego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/logfields"
	"github.com/pomerium/pomerium/pkg/nullable"
	"github.com/pomerium/pomerium/pkg/storage"
)

func BenchmarkHeadersEvaluator(b *testing.B) {
	ctx := b.Context()

	privateJWK, _ := newJWK(b)

	iat := time.Unix(1686870680, 0)

	ctx = storage.WithQuerier(ctx, storage.NewStaticQuerier([]proto.Message{
		&session.Session{Id: "s1", ImpersonateSessionId: new("s2"), UserId: "u1"},
		&session.Session{Id: "s2", UserId: "u2", Claims: map[string]*structpb.ListValue{
			"name": {Values: []*structpb.Value{
				structpb.NewStringValue("n1"),
			}},
		}, IssuedAt: timestamppb.New(iat)},
		&user.User{Id: "u2", Name: "USER#2"},
		newDirectoryUserRecord(directory.User{ID: "u2", GroupIDs: []string{"g1", "g2", "g3", "g4"}}),
		newDirectoryGroupRecord(directory.Group{ID: "g1", Name: "GROUP1"}),
		newDirectoryGroupRecord(directory.Group{ID: "g2", Name: "GROUP2"}),
		newDirectoryGroupRecord(directory.Group{ID: "g3", Name: "GROUP3"}),
		newDirectoryGroupRecord(directory.Group{ID: "g4", Name: "GROUP4"}),
	}...))

	for _, bc := range []struct {
		name          string
		passIdentity  bool
		requestHeader map[string]string
	}{
		{name: "signed", passIdentity: true, requestHeader: map[string]string{
			"X-Custom-Header":         "CUSTOM_VALUE",
			"X-ID-Token":              "${pomerium.id_token}",
			"X-Access-Token":          "${pomerium.access_token}",
			"Client-Cert-Fingerprint": "${pomerium.client_cert_fingerprint}",
			"Authorization":           "Bearer ${pomerium.jwt}",
		}},
		{name: "unused", passIdentity: false, requestHeader: map[string]string{
			"X-Custom-Header":         "CUSTOM_VALUE",
			"X-ID-Token":              "${pomerium.id_token}",
			"X-Access-Token":          "${pomerium.access_token}",
			"Client-Cert-Fingerprint": "${pomerium.client_cert_fingerprint}",
		}},
	} {
		b.Run(bc.name, func(b *testing.B) {
			s := store.New()
			s.UpdateJWTClaimHeaders(config.NewJWTClaimHeaders("email", "groups", "user", "CUSTOM_KEY"))
			s.UpdateSigningKey(privateJWK)

			e := NewHeadersEvaluator(s)

			req := &Request{
				HTTP: RequestHTTP{
					Method:   "GET",
					Hostname: "from.example.com",
				},
				Policy: &config.Policy{
					SetRequestHeaders: bc.requestHeader,
				},
				Session: RequestSession{
					ID: "s1",
				},
				PassIdentityHeaders: bc.passIdentity,
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				res, err := e.Evaluate(ctx, req, rego.EvalTime(iat))
				require.NoError(b, err)
				_ = res
			}
		})
	}
}

func TestHeadersEvaluator(t *testing.T) {
	t.Parallel()

	type A = []any
	type M = map[string]any

	privateJWK, publicJWK := newJWK(t)

	iat := time.Unix(1686870680, 0)

	eval := func(_ *testing.T, data []proto.Message, input *Request) (*HeadersResponse, error) {
		ctx := t.Context()
		ctx = storage.WithQuerier(ctx, storage.NewStaticQuerier(data...))
		store := store.New()
		store.UpdateJWTClaimHeaders(config.NewJWTClaimHeaders("name", "email", "groups", "user", "CUSTOM_KEY"))
		store.UpdateSigningKey(privateJWK)
		e := NewHeadersEvaluator(store)
		req := *input
		req.PassIdentityHeaders = true
		return e.Evaluate(ctx, &req, rego.EvalTime(iat))
	}

	t.Run("jwt", func(t *testing.T) {
		output, err := eval(t,
			[]proto.Message{
				&session.Session{Id: "s1", ImpersonateSessionId: new("s2"), UserId: "u1"},
				&session.Session{Id: "s2", UserId: "u2", Claims: map[string]*structpb.ListValue{
					"name": {Values: []*structpb.Value{
						structpb.NewStringValue("n1"),
					}},
					"CUSTOM_KEY": {Values: []*structpb.Value{
						structpb.NewStringValue("v1"),
						structpb.NewStringValue("v2"),
						structpb.NewStringValue("v3"),
					}},
				}, IssuedAt: timestamppb.New(iat)},
				&user.User{Id: "u2", Claims: map[string]*structpb.ListValue{
					"name": {Values: []*structpb.Value{
						structpb.NewStringValue("n1"),
					}},
				}},
				newDirectoryUserRecord(directory.User{ID: "u2", GroupIDs: []string{"g1", "g2", "g3", "g4"}}),
				newDirectoryGroupRecord(directory.Group{ID: "g1", Name: "GROUP1", Email: "g1@example.com"}),
				newDirectoryGroupRecord(directory.Group{ID: "g2", Name: "GROUP2", Email: "g2@example.com"}),
				newDirectoryGroupRecord(directory.Group{ID: "g3", Name: "GROUP3", Email: "g3@example.com"}),
				newDirectoryGroupRecord(directory.Group{ID: "g4", Name: "GROUP4", Email: "g4@example.com"}),
			},
			&Request{
				HTTP: RequestHTTP{
					Hostname: "from.example.com",
				},
				Policy: &config.Policy{},
				Session: RequestSession{
					ID: "s1",
				},
			})
		require.NoError(t, err)

		jwtHeader := output.Headers.Get("X-Pomerium-Jwt-Assertion")

		// Make sure the 'iat' and 'exp' claims can be parsed as an integer. We
		// need to do some explicit decoding in order to be able to verify
		// this, as by default json.Unmarshal() will make no distinction
		// between numeric formats.
		d := json.NewDecoder(bytes.NewReader(decodeJWSPayload(t, jwtHeader)))
		d.UseNumber()
		var jwtPayloadDecoded map[string]any
		err = d.Decode(&jwtPayloadDecoded)
		require.NoError(t, err)

		// The 'iat' and 'exp' claims are set based on the current time.
		assert.Equal(t, json.Number(fmt.Sprint(iat.Unix())), jwtPayloadDecoded["iat"],
			"unexpected 'iat' timestamp format")
		assert.Equal(t, json.Number(fmt.Sprint(iat.Add(5*time.Minute).Unix())), jwtPayloadDecoded["exp"],
			"unexpected 'exp' timestamp format")

		rawJWT, err := jwt.ParseSigned(jwtHeader, []jose.SignatureAlgorithm{jose.ES256})
		require.NoError(t, err)

		var claims M
		err = rawJWT.Claims(publicJWK, &claims)
		require.NoError(t, err)

		assert.NotEmpty(t, claims["jti"])
		assert.Equal(t, claims["iss"], "from.example.com")
		assert.Equal(t, claims["aud"], "from.example.com")
		assert.Equal(t, claims["exp"], math.Round(claims["exp"].(float64)))
		assert.LessOrEqual(t, claims["exp"], float64(time.Now().Add(time.Minute*6).Unix()),
			"JWT should expire within 5 minutes, but got: %v", claims["exp"])
		assert.Equal(t, "s1", claims["sid"], "should set session id to input session id")
		assert.Equal(t, "u2", claims["sub"], "should set subject to user id")
		assert.Equal(t, "u2", claims["user"], "should set user to user id")
		assert.Equal(t, "n1", claims["name"], "should set name")
		assert.Equal(t, "v1,v2,v3", claims["CUSTOM_KEY"], "should set CUSTOM_KEY")
		assert.Equal(t, []any{"g1", "g2", "g3", "g4", "GROUP1", "GROUP2", "GROUP3", "GROUP4"}, claims["groups"])
	})

	t.Run("jwt no groups", func(t *testing.T) {
		t.Parallel()

		output, err := eval(t,
			[]protoreflect.ProtoMessage{
				&session.Session{Id: "s1", UserId: "u1", Claims: map[string]*structpb.ListValue{
					"name": {Values: []*structpb.Value{
						structpb.NewStringValue("User Name"),
					}},
				}},
			},
			&Request{
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		jwtHeader := output.Headers.Get("X-Pomerium-Jwt-Assertion")
		var decoded map[string]any
		err = json.Unmarshal(decodeJWSPayload(t, jwtHeader), &decoded)
		require.NoError(t, err)
		assert.Equal(t, []any{}, decoded["groups"])
	})

	t.Run("set_request_headers", func(t *testing.T) {
		output, err := eval(t,
			[]proto.Message{
				&session.Session{Id: "s1", IdToken: &session.IDToken{
					Raw: "ID_TOKEN",
				}, OauthToken: &session.OAuthToken{
					AccessToken: "ACCESS_TOKEN",
				}},
			},
			&Request{
				HTTP: RequestHTTP{
					Hostname:          "from.example.com",
					ClientCertificate: ClientCertificateInfo{Leaf: testValidCert},
					Headers: map[string]string{
						"X-Incoming-Header": "INCOMING",
					},
				},
				Policy: &config.Policy{
					SetRequestHeaders: map[string]string{
						"X-Custom-Header":          "CUSTOM_VALUE",
						"X-ID-Token":               "${pomerium.id_token}",
						"X-Access-Token":           "${pomerium.access_token}",
						"Client-Cert-Fingerprint":  "${pomerium.client_cert_fingerprint}",
						"Authorization":            "Bearer ${pomerium.jwt}",
						"Foo":                      "escaped $$dollar sign",
						"X-Incoming-Custom-Header": `From-Incoming ${pomerium.request.headers["X-Incoming-Header"]}`,
					},
				},
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)

		assert.Equal(t, "CUSTOM_VALUE", output.Headers.Get("X-Custom-Header"))
		assert.Equal(t, "ID_TOKEN", output.Headers.Get("X-ID-Token"))
		assert.Equal(t, "ACCESS_TOKEN", output.Headers.Get("X-Access-Token"))
		assert.Equal(t, "3febe6467787e93f0a01030e0803072feaa710f724a9dc74de05cfba3d4a6d23",
			output.Headers.Get("Client-Cert-Fingerprint"))
		assert.Equal(t, "escaped $dollar sign", output.Headers.Get("Foo"))
		assert.Equal(t, "From-Incoming INCOMING", output.Headers.Get("X-Incoming-Custom-Header"))
		authHeader := output.Headers.Get("Authorization")
		assert.True(t, strings.HasPrefix(authHeader, "Bearer "))
		authHeader = strings.TrimPrefix(authHeader, "Bearer ")
		token, err := jwt.ParseSigned(authHeader, []jose.SignatureAlgorithm{jose.ES256})
		require.NoError(t, err)
		var claims jwt.Claims
		require.NoError(t, token.Claims(publicJWK, &claims))
		assert.Equal(t, "from.example.com", claims.Issuer)
		assert.Equal(t, jwt.Audience{"from.example.com"}, claims.Audience)
	})

	t.Run("set_request_headers no repeated substitution", func(t *testing.T) {
		output, err := eval(t,
			[]proto.Message{
				&session.Session{Id: "s1", IdToken: &session.IDToken{
					Raw: "$pomerium.access_token",
				}, OauthToken: &session.OAuthToken{
					AccessToken: "ACCESS_TOKEN",
				}},
			},
			&Request{
				Session: RequestSession{ID: "s1"},
				Policy: &config.Policy{
					SetRequestHeaders: map[string]string{
						"X-ID-Token": "${pomerium.id_token}",
					},
				},
			})
		require.NoError(t, err)

		assert.Equal(t, "$pomerium.access_token", output.Headers.Get("X-ID-Token"))
	})

	t.Run("set_request_headers original behavior", func(t *testing.T) {
		output, err := eval(t,
			[]proto.Message{
				&session.Session{Id: "s1", IdToken: &session.IDToken{
					Raw: "ID_TOKEN",
				}, OauthToken: &session.OAuthToken{
					AccessToken: "ACCESS_TOKEN",
				}},
			},
			&Request{
				Policy: &config.Policy{
					SetRequestHeaders: map[string]string{
						"Authorization": "Bearer ${pomerium.id_token}",
					},
				},
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)

		assert.Equal(t, "Bearer ID_TOKEN", output.Headers.Get("Authorization"))
	})

	t.Run("set_request_headers no client cert", func(t *testing.T) {
		output, err := eval(t, nil,
			&Request{
				Policy: &config.Policy{
					SetRequestHeaders: map[string]string{
						"dns":         "${pomerium.client_cert_san_dns}",
						"email":       "${pomerium.client_cert_san_email}",
						"fingerprint": "${pomerium.client_cert_fingerprint}",
					},
				},
			})
		require.NoError(t, err)

		assert.Equal(t, "", output.Headers.Get("dns"))
		assert.Equal(t, "", output.Headers.Get("email"))
		assert.Equal(t, "", output.Headers.Get("fingerprint"))
	})

	t.Run("client_cert_san_dns", func(t *testing.T) {
		output, err := eval(t,
			nil,
			&Request{
				HTTP: RequestHTTP{
					ClientCertificate: ClientCertificateInfo{Leaf: testValidCertWithDNSSANs},
				},
				Policy: &config.Policy{
					SetRequestHeaders: map[string]string{
						"Client-Cert-San-Dns": "${pomerium.client_cert_san_dns}",
					},
				},
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Equal(t, "a.client3.example.com,b.client3.example.com", output.Headers.Get("Client-Cert-San-Dns"))
	})

	t.Run("client_cert_san_email", func(t *testing.T) {
		output, err := eval(t,
			nil,
			&Request{
				HTTP: RequestHTTP{
					ClientCertificate: ClientCertificateInfo{Leaf: testValidCertWithEmailSAN},
				},
				Policy: &config.Policy{
					SetRequestHeaders: map[string]string{
						"Client-Cert-San-Email": "${pomerium.client_cert_san_email}",
					},
				},
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Equal(t, "client4@example.com", output.Headers.Get("Client-Cert-San-Email"))
	})

	t.Run("kubernetes", func(t *testing.T) {
		t.Parallel()

		output, err := eval(t,
			[]protoreflect.ProtoMessage{
				&session.Session{Id: "s1", UserId: "u1"},
				&user.User{Id: "u1", Email: "u1@example.com"},
				newDirectoryUserRecord(directory.User{
					ID:       "u1",
					GroupIDs: []string{"g1", "g2", "g3"},
				}),
				newDirectoryGroupRecord(directory.Group{
					ID:   "g1",
					Name: "GROUP1",
				}),
				newDirectoryGroupRecord(directory.Group{
					ID:   "g2",
					Name: "GROUP2",
				}),
			},
			&Request{
				Policy: &config.Policy{
					KubernetesServiceAccountToken: "TOKEN",
				},
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Equal(t, "Bearer TOKEN", output.Headers.Get("Authorization"))
		testutil.AssertProtoJSONEqual(t, `{
			"pomerium_impersonate_user": "u1@example.com",
			"pomerium_impersonate_groups": ["g1", "g2", "g3", "GROUP1", "GROUP2"]
		}`, &structpb.Struct{Fields: output.DynamicMetadata})
	})

	t.Run("kubernetes without email", func(t *testing.T) {
		t.Parallel()

		output, err := eval(t,
			[]protoreflect.ProtoMessage{
				&session.Session{Id: "s1", UserId: "u1"},
				&user.User{Id: "u1"},
				newDirectoryUserRecord(directory.User{
					ID:       "u1",
					GroupIDs: []string{"g1"},
				}),
			},
			&Request{
				Policy: &config.Policy{
					KubernetesServiceAccountToken: "TOKEN",
				},
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Empty(t, output.Headers.Values("Authorization"))
		assert.Empty(t, output.DynamicMetadata)
		assert.Contains(t, output.HeadersToRemove, "Authorization")
	})

	t.Run("routing key", func(t *testing.T) {
		t.Parallel()

		output, err := eval(t,
			[]protoreflect.ProtoMessage{},
			&Request{
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Empty(t, output.Headers.Get("X-Pomerium-Routing-Key"))

		output, err = eval(t,
			[]protoreflect.ProtoMessage{},
			&Request{
				Policy: &config.Policy{
					LoadBalancingPolicy: nullable.FromPtr(configpb.LoadBalancingPolicy_LOAD_BALANCING_POLICY_MAGLEV.Enum()),
				},
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Equal(t, "e8bc163c82eee18733288c7d4ac636db3a6deb013ef2d37b68322be20edc45cc", output.Headers.Get("X-Pomerium-Routing-Key"))

		output, err = eval(t,
			[]protoreflect.ProtoMessage{},
			&Request{
				Policy: &config.Policy{
					LoadBalancingPolicy: nullable.FromPtr(configpb.LoadBalancingPolicy_LOAD_BALANCING_POLICY_MAGLEV.Enum()),
				},
			})
		require.NoError(t, err)
		assert.Empty(t, output.Headers.Get("X-Pomerium-Routing-Key"))
	})

	t.Run("jwt payload email", func(t *testing.T) {
		t.Parallel()

		output, err := eval(t,
			[]protoreflect.ProtoMessage{
				&session.Session{Id: "s1", UserId: "u1"},
				&user.User{Id: "u1", Email: "user@example.com"},
			},
			&Request{
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Equal(t, "user@example.com", output.Headers.Get("X-Pomerium-Claim-Email"))

		output, err = eval(t,
			[]protoreflect.ProtoMessage{
				&session.Session{Id: "s1", UserId: "u1"},
				newDirectoryUserRecord(directory.User{ID: "u1", Email: "directory-user@example.com"}),
			},
			&Request{
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Equal(t, "directory-user@example.com", output.Headers.Get("X-Pomerium-Claim-Email"))
	})
	t.Run("jwt payload name", func(t *testing.T) {
		t.Parallel()

		output, err := eval(t,
			[]protoreflect.ProtoMessage{
				&session.Session{Id: "s1", UserId: "u1", Claims: map[string]*structpb.ListValue{
					"name": {Values: []*structpb.Value{
						structpb.NewStringValue("NAME_FROM_SESSION"),
					}},
				}},
			},
			&Request{
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Equal(t, "NAME_FROM_SESSION", output.Headers.Get("X-Pomerium-Claim-Name"))

		output, err = eval(t,
			[]protoreflect.ProtoMessage{
				&session.Session{Id: "s1", UserId: "u1"},
				&user.User{Id: "u1", Claims: map[string]*structpb.ListValue{
					"name": {Values: []*structpb.Value{
						structpb.NewStringValue("NAME_FROM_USER"),
					}},
				}},
			},
			&Request{
				Session: RequestSession{ID: "s1"},
			})
		require.NoError(t, err)
		assert.Equal(t, "NAME_FROM_USER", output.Headers.Get("X-Pomerium-Claim-Name"))
	})

	t.Run("service account", func(t *testing.T) {
		t.Parallel()

		output, err := eval(t,
			[]protoreflect.ProtoMessage{
				&user.ServiceAccount{Id: "sa1", UserId: "u1"},
				&user.User{Id: "u1", Email: "u1@example.com"},
			},
			&Request{
				Session: RequestSession{ID: "sa1"},
			})
		require.NoError(t, err)
		assert.Equal(t, "u1@example.com", output.Headers.Get("X-Pomerium-Claim-Email"))
	})

	t.Run("mcp headers", func(t *testing.T) {
		t.Parallel()

		mockProvider := &mockMCPAccessTokenProvider{
			sessionToken: "session-access-token-123",
		}

		evalWithMCP := func(_ *testing.T, data []proto.Message, input *Request) (*HeadersResponse, error) {
			ctx := t.Context()
			ctx = storage.WithQuerier(ctx, storage.NewStaticQuerier(data...))
			store := store.New()
			store.UpdateJWTClaimHeaders(config.NewJWTClaimHeaders("name", "email", "groups", "user"))
			store.UpdateSigningKey(privateJWK)
			store.UpdateMCPAccessTokenProvider(mockProvider)
			e := NewHeadersEvaluator(store)
			req := *input
			req.PassIdentityHeaders = true
			return e.Evaluate(ctx, &req, rego.EvalTime(iat))
		}

		t.Run("mcp client", func(t *testing.T) {
			output, err := evalWithMCP(t,
				[]proto.Message{
					&session.Session{Id: "s1", UserId: "u1"},
				},
				&Request{
					Policy: &config.Policy{
						MCP: &config.MCP{
							Client: &config.MCPClient{},
						},
					},
					Session: RequestSession{ID: "s1"},
				})
			require.NoError(t, err)
			assert.Equal(t, "Bearer session-access-token-123", output.Headers.Get("Authorization"))
		})

		t.Run("mcp server with upstream oauth2", func(t *testing.T) {
			// ext_proc handles upstream token injection; the authorize evaluator
			// only strips the Authorization header for all MCP server routes.
			output, err := evalWithMCP(t,
				[]proto.Message{
					&session.Session{Id: "s1", UserId: "u1"},
					&user.User{Id: "u1", Email: "user@example.com"},
				},
				&Request{
					HTTP: RequestHTTP{
						Host: "api.example.com",
					},
					Policy: &config.Policy{
						MCP: &config.MCP{
							Server: &config.MCPServer{
								UpstreamOAuth2: &config.UpstreamOAuth2{
									ClientID:     "client123",
									ClientSecret: "secret456",
									Scopes:       []string{"read", "write"},
								},
							},
						},
					},
					Session: RequestSession{ID: "s1"},
				})
			require.NoError(t, err)
			assert.Contains(t, output.HeadersToRemove, "Authorization")
		})

		t.Run("mcp server without upstream oauth2", func(t *testing.T) {
			output, err := evalWithMCP(t,
				[]proto.Message{
					&session.Session{Id: "s1", UserId: "u1"},
				},
				&Request{
					Policy: &config.Policy{
						MCP: &config.MCP{
							Server: &config.MCPServer{},
						},
					},
					Session: RequestSession{ID: "s1"},
				})
			require.NoError(t, err)
			// Should delete Authorization header when no upstream OAuth2 is configured
			assert.Contains(t, output.HeadersToRemove, "Authorization")
		})

		t.Run("mcp server with google cloud serverless auth does not conflict", func(t *testing.T) {
			withMockGCP(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("mock-identity-token"))
			})

			output, err := evalWithMCP(t,
				[]proto.Message{
					&session.Session{Id: "s1", UserId: "u1"},
				},
				&Request{
					Policy: &config.Policy{
						To: config.WeightedURLs{{URL: *mustParseURL("https://myservice.run.app")}},
						MCP: &config.MCP{
							Server: &config.MCPServer{},
						},
						EnableGoogleCloudServerlessAuthentication: true,
					},
					Session: RequestSession{ID: "s1"},
				})
			require.NoError(t, err)
			assert.Contains(t, output.HeadersToRemove, "Authorization")
			// MCP strips Authorization; Cloud Run token uses a separate header
			// so the two features don't conflict.
			assert.Empty(t, output.Headers.Get("Authorization"))
			assert.Equal(t, "Bearer mock-identity-token",
				output.Headers.Get("X-Serverless-Authorization"))
		})

		t.Run("no mcp config", func(t *testing.T) {
			output, err := evalWithMCP(t,
				[]proto.Message{
					&session.Session{Id: "s1", UserId: "u1"},
				},
				&Request{
					Policy:  &config.Policy{},
					Session: RequestSession{ID: "s1"},
				})
			require.NoError(t, err)
			// Should not set Authorization header when no MCP config
			assert.Empty(t, output.Headers.Get("Authorization"))
		})

		t.Run("no session id", func(t *testing.T) {
			output, err := evalWithMCP(t,
				[]proto.Message{},
				&Request{
					Policy: &config.Policy{
						MCP: &config.MCP{
							Client: &config.MCPClient{},
						},
					},
					Session: RequestSession{ID: ""},
				})
			require.NoError(t, err)
			// Should not set Authorization header when no session ID
			assert.Empty(t, output.Headers.Get("Authorization"))
		})

		t.Run("no mcp provider", func(t *testing.T) {
			// Test without MCP provider
			ctx := t.Context()
			ctx = storage.WithQuerier(ctx, storage.NewStaticQuerier(
				&session.Session{Id: "s1", UserId: "u1"},
			))
			store := store.New()
			store.UpdateJWTClaimHeaders(config.NewJWTClaimHeaders("name", "email", "groups", "user"))
			store.UpdateSigningKey(privateJWK)
			// Don't set MCP provider
			e := NewHeadersEvaluator(store)

			output, err := e.Evaluate(ctx, &Request{
				Policy: &config.Policy{
					MCP: &config.MCP{
						Client: &config.MCPClient{},
					},
				},
				Session: RequestSession{ID: "s1"},
			}, rego.EvalTime(iat))
			require.NoError(t, err)
			// Should not set Authorization header when no MCP provider
			assert.Empty(t, output.Headers.Get("Authorization"))
		})

		t.Run("mcp client token error", func(t *testing.T) {
			errorProvider := &mockMCPAccessTokenProvider{
				sessionTokenError: fmt.Errorf("failed to get session token"),
			}

			ctx := t.Context()
			ctx = storage.WithQuerier(ctx, storage.NewStaticQuerier(
				&session.Session{Id: "s1", UserId: "u1"},
			))
			store := store.New()
			store.UpdateJWTClaimHeaders(config.NewJWTClaimHeaders("name", "email", "groups", "user"))
			store.UpdateSigningKey(privateJWK)
			store.UpdateMCPAccessTokenProvider(errorProvider)
			e := NewHeadersEvaluator(store)

			_, err := e.Evaluate(ctx, &Request{
				Policy: &config.Policy{
					MCP: &config.MCP{
						Client: &config.MCPClient{},
					},
				},
				Session: RequestSession{ID: "s1"},
			}, rego.EvalTime(iat))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "error getting MCP access token")
			assert.Contains(t, err.Error(), "failed to get session token")
		})
	})
}

func TestHeadersEvaluator_JWTAssertionHeaderWhenUsed(t *testing.T) {
	t.Parallel()

	privateJWK, _ := newJWK(t)

	for _, tc := range []struct {
		name                string
		passIdentityHeaders bool
		internal            bool
		setJWTHeader        bool
		callerHeader        bool
		wantAssertion       bool
		wantRemoved         bool
	}{
		{name: "disabled", wantAssertion: false},
		{name: "pass_identity_headers on", passIdentityHeaders: true, wantAssertion: true},
		{name: "internal request", internal: true, wantAssertion: true},
		{name: "set_request_headers uses the JWT", setJWTHeader: true, wantAssertion: false},
		{name: "caller header, disabled", callerHeader: true, wantAssertion: false, wantRemoved: true},
		{name: "caller header, pass_identity_headers on", passIdentityHeaders: true, callerHeader: true, wantAssertion: true, wantRemoved: false},
		{name: "caller header, internal request", internal: true, callerHeader: true, wantAssertion: true, wantRemoved: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier(
				&session.Session{Id: "s1", UserId: "u1"},
			))
			s := store.New()
			s.UpdateSigningKey(privateJWK)

			policy := &config.Policy{}
			if tc.setJWTHeader {
				policy.SetRequestHeaders = map[string]string{"X-JWT": "${pomerium.jwt}"}
			}
			httpReq := RequestHTTP{Hostname: "from.example.com"}
			if tc.callerHeader {
				httpReq.Headers = map[string]string{"X-Pomerium-Jwt-Assertion": "caller.supplied.value"}
			}
			output, err := NewHeadersEvaluator(s).Evaluate(ctx, &Request{
				HTTP:                httpReq,
				Policy:              policy,
				Session:             RequestSession{ID: "s1"},
				IsInternal:          tc.internal,
				PassIdentityHeaders: tc.passIdentityHeaders,
			})
			require.NoError(t, err)

			_, hasAssertion := output.Headers["X-Pomerium-Jwt-Assertion"]
			assert.Equal(t, tc.wantAssertion, hasAssertion)
			assert.Equal(t, tc.wantRemoved, slices.Contains(output.HeadersToRemove, "X-Pomerium-Jwt-Assertion"))
			if hasAssertion {
				assert.NotEqual(t, "caller.supplied.value", output.Headers.Get("X-Pomerium-Jwt-Assertion"))
			}
			if tc.setJWTHeader {
				assert.Len(t, strings.Split(output.Headers.Get("X-JWT"), "."), 3)
			}
		})
	}
}

func TestHeadersEvaluator_JWTIssuerFormat(t *testing.T) {
	t.Parallel()

	privateJWK, _ := newJWK(t)

	store := store.New()
	store.UpdateSigningKey(privateJWK)

	eval := func(_ *testing.T, input *Request) (*HeadersResponse, error) {
		ctx := t.Context()
		e := NewHeadersEvaluator(store)
		req := *input
		req.PassIdentityHeaders = true
		return e.Evaluate(ctx, &req)
	}

	hostname := "route.example.com"

	cases := []struct {
		globalFormat *configpb.IssuerFormat
		routeFormat  *configpb.IssuerFormat
		expected     string
	}{
		{nil, nil, "route.example.com"},
		{configpb.IssuerFormat_IssuerHostOnly.Enum(), nil, "route.example.com"},
		{configpb.IssuerFormat_IssuerURI.Enum(), nil, "https://route.example.com/"},

		{nil, configpb.IssuerFormat_IssuerHostOnly.Enum(), "route.example.com"},
		{configpb.IssuerFormat_IssuerHostOnly.Enum(), configpb.IssuerFormat_IssuerHostOnly.Enum(), "route.example.com"},
		{configpb.IssuerFormat_IssuerURI.Enum(), configpb.IssuerFormat_IssuerHostOnly.Enum(), "route.example.com"},

		{nil, configpb.IssuerFormat_IssuerURI.Enum(), "https://route.example.com/"},
		{configpb.IssuerFormat_IssuerHostOnly.Enum(), configpb.IssuerFormat_IssuerURI.Enum(), "https://route.example.com/"},
		{configpb.IssuerFormat_IssuerURI.Enum(), configpb.IssuerFormat_IssuerURI.Enum(), "https://route.example.com/"},
	}

	for _, tc := range cases {
		t.Run("", func(t *testing.T) {
			store.UpdateDefaultJWTIssuerFormat(nullable.FromPtr(tc.globalFormat))
			output, err := eval(t,
				&Request{
					HTTP: RequestHTTP{
						Hostname: hostname,
					},
					Policy: &config.Policy{
						JWTIssuerFormat: nullable.FromPtr(tc.routeFormat),
					},
				})
			require.NoError(t, err)
			m := decodeJWTAssertion(t, output.Headers)
			assert.Equal(t, tc.expected, m["iss"],
				"unexpected issuer for global format=%q, route format=%q",
				tc.globalFormat, tc.routeFormat)
		})
	}
}

func TestHeadersEvaluator_CallerCredentials(t *testing.T) {
	t.Parallel()

	privateJWK, _ := newJWK(t)

	const jwt = configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_JWT

	cases := []struct {
		name       string
		format     configpb.BearerTokenFormat
		internal   bool
		policy     config.Policy
		headers    map[string]string
		wantRemove []string
		wantAuth   string
	}{
		{
			name:       "jwt route strips the caller's bearer token",
			format:     jwt,
			headers:    map[string]string{"Authorization": "Bearer caller-jwt"},
			wantRemove: []string{"Authorization"},
		},
		{
			name:       "jwt route strips a lowercase bearer scheme",
			format:     jwt,
			headers:    map[string]string{"Authorization": "bearer caller-jwt"},
			wantRemove: []string{"Authorization"},
		},
		{
			name:    "jwt route keeps a non-bearer Authorization",
			format:  jwt,
			headers: map[string]string{"Authorization": "Basic dXNlcjpwYXNz"},
		},
		{
			name:     "jwt route set_request_headers Authorization wins",
			format:   jwt,
			policy:   config.Policy{SetRequestHeaders: map[string]string{"Authorization": "Bearer upstream-api-key"}},
			headers:  map[string]string{"Authorization": "Bearer caller-jwt"},
			wantAuth: "Bearer upstream-api-key",
		},
		{
			name:     "jwt route kubernetes token wins",
			format:   jwt,
			policy:   config.Policy{KubernetesServiceAccountToken: "TOKEN"},
			headers:  map[string]string{"Authorization": "Bearer caller-jwt"},
			wantAuth: "Bearer TOKEN",
		},
		{
			name:     "jwt route mcp client token wins",
			format:   jwt,
			policy:   config.Policy{MCP: &config.MCP{Client: &config.MCPClient{}}},
			headers:  map[string]string{"Authorization": "Bearer caller-jwt"},
			wantAuth: "Bearer mcp-access-token",
		},
		{
			name:       "jwt route mcp server strips once",
			format:     jwt,
			policy:     config.Policy{MCP: &config.MCP{Server: &config.MCPServer{}}},
			headers:    map[string]string{"Authorization": "Bearer caller-jwt"},
			wantRemove: []string{"Authorization"},
		},
		{
			name:     "internal request keeps the caller's bearer token",
			format:   jwt,
			internal: true,
			headers:  map[string]string{"Authorization": "Bearer caller-jwt"},
		},
		{
			name:    "default route passes the bearer token through",
			format:  configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			headers: map[string]string{"Authorization": "Bearer upstream-token"},
		},
		{
			name:       "idp access token route strips the caller's bearer token",
			format:     configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_IDP_ACCESS_TOKEN,
			headers:    map[string]string{"Authorization": "Bearer idp-access-token"},
			wantRemove: []string{"Authorization"},
		},
		{
			name:       "idp identity token route strips the caller's bearer token",
			format:     configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_IDP_IDENTITY_TOKEN,
			headers:    map[string]string{"Authorization": "Bearer idp-identity-token"},
			wantRemove: []string{"Authorization"},
		},
		{
			name:       "default route strips a Pomerium JWT bearer token",
			format:     configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			headers:    map[string]string{"Authorization": "Bearer Pomerium-caller-jwt"},
			wantRemove: []string{"Authorization"},
		},
		{
			name:       "unset format strips a Pomerium JWT bearer token",
			format:     configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_UNKNOWN,
			headers:    map[string]string{"Authorization": "Bearer Pomerium-caller-jwt"},
			wantRemove: []string{"Authorization"},
		},
		{
			name:     "default route set_request_headers Authorization wins over a Pomerium JWT",
			format:   configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			policy:   config.Policy{SetRequestHeaders: map[string]string{"Authorization": "Bearer upstream-api-key"}},
			headers:  map[string]string{"Authorization": "Bearer Pomerium-caller-jwt"},
			wantAuth: "Bearer upstream-api-key",
		},
		{
			name:     "internal request keeps a Pomerium JWT bearer token",
			format:   configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			internal: true,
			headers:  map[string]string{"Authorization": "Bearer Pomerium-caller-jwt"},
		},
		{
			name:       "Authorization: Pomerium JWT is stripped",
			format:     configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			headers:    map[string]string{"Authorization": "Pomerium caller-jwt"},
			wantRemove: []string{"Authorization"},
		},
		{
			name:     "set_request_headers Authorization wins over Authorization: Pomerium",
			format:   configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			policy:   config.Policy{SetRequestHeaders: map[string]string{"Authorization": "Pomerium upstream-jwt"}},
			headers:  map[string]string{"Authorization": "Pomerium caller-jwt"},
			wantAuth: "Pomerium upstream-jwt",
		},
		{
			name:    "set_request_headers Authorization rendered empty wins over Authorization: Pomerium",
			format:  configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			policy:  config.Policy{SetRequestHeaders: map[string]string{"Authorization": "${pomerium.access_token}"}},
			headers: map[string]string{"Authorization": "Pomerium caller-jwt"},
		},
		{
			name:       "X-Pomerium-Authorization is stripped",
			format:     configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			headers:    map[string]string{"X-Pomerium-Authorization": "caller-jwt"},
			wantRemove: []string{"X-Pomerium-Authorization"},
		},
		{
			name:       "X-Pomerium-Authorization is stripped alongside a passed-through bearer token",
			format:     configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			headers:    map[string]string{"X-Pomerium-Authorization": "caller-jwt", "Authorization": "Bearer upstream-token"},
			wantRemove: []string{"X-Pomerium-Authorization"},
		},
		{
			name:     "internal request keeps X-Pomerium-Authorization",
			format:   configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT,
			internal: true,
			headers:  map[string]string{"X-Pomerium-Authorization": "caller-jwt"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := store.New()
			s.UpdateSigningKey(privateJWK)
			s.UpdateMCPAccessTokenProvider(&mockMCPAccessTokenProvider{sessionToken: "mcp-access-token"})

			ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier(
				&session.Session{Id: "s1", UserId: "u1"},
				&user.User{Id: "u1", Email: "u1@example.com"},
			))
			output, err := NewHeadersEvaluator(s).Evaluate(ctx, &Request{
				IsInternal:          tc.internal,
				PassIdentityHeaders: true,
				Policy:              &tc.policy,
				BearerTokenFormat:   tc.format,
				HTTP: RequestHTTP{
					Headers: tc.headers,
				},
				Session: RequestSession{ID: "s1"},
			})
			require.NoError(t, err)

			assert.ElementsMatch(t, tc.wantRemove, output.HeadersToRemove)
			assert.Equal(t, tc.wantAuth, output.Headers.Get("Authorization"))
		})
	}
}

func TestHeadersEvaluator_JWTAssertionFor(t *testing.T) {
	t.Parallel()

	privateJWK, publicJWK := newJWK(t)
	otherJWK, _ := newJWK(t)

	now := time.Unix(1686870680, 0)
	identityA := signTestJWT(t, privateJWK, "identity-a", now.Add(5*time.Minute))
	identityB := signTestJWT(t, privateJWK, "identity-b", now.Add(5*time.Minute))
	expired := signTestJWT(t, privateJWK, "identity-a", now.Add(-5*time.Minute))
	otherIssuer := signTestJWT(t, otherJWK, "identity-a", now.Add(5*time.Minute))

	jwtForKey := httputil.CanonicalHeaderKey(httputil.HeaderPomeriumJWTAssertionFor)
	jwtKey := httputil.CanonicalHeaderKey(httputil.HeaderPomeriumJWTAssertion)

	tcs := []struct {
		name            string
		policy          config.Policy
		src             map[string]string
		jwtAssertionFor string
		removed         bool
	}{
		{
			name: "none",
			src:  map[string]string{},
		},
		{
			name: "assertion",
			src: map[string]string{
				jwtKey: identityA,
			},
			jwtAssertionFor: identityA,
		},
		{
			name: "assertion for",
			src: map[string]string{
				jwtForKey: identityA,
				jwtKey:    identityB,
			},
			jwtAssertionFor: identityA,
		},
		{
			name: "spoofed assertion for",
			src: map[string]string{
				jwtForKey: "admin@example.com",
			},
			removed: true,
		},
		{
			name: "spoofed assertion",
			src: map[string]string{
				jwtKey: "admin@example.com",
			},
		},
		{
			name: "spoofed assertion for, valid assertion",
			src: map[string]string{
				jwtForKey: "admin@example.com",
				jwtKey:    identityB,
			},
			removed: true,
		},
		{
			name: "expired assertion for",
			src: map[string]string{
				jwtForKey: expired,
			},
			removed: true,
		},
		{
			name: "expired assertion",
			src: map[string]string{
				jwtKey: expired,
			},
		},
		{
			name: "assertion for from other key",
			src: map[string]string{
				jwtForKey: otherIssuer,
			},
			removed: true,
		},
		{
			name: "assertion from other key",
			src: map[string]string{
				jwtKey: otherIssuer,
			},
		},
		{
			name: "set_request_headers wins",
			policy: config.Policy{
				SetRequestHeaders: map[string]string{
					jwtForKey: "route-value",
				},
			},
			src: map[string]string{
				jwtForKey: identityA,
			},
			jwtAssertionFor: "route-value",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := store.New()
			s.UpdateSigningKey(privateJWK)
			s.UpdateJWTAssertionKeys(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{*publicJWK}})

			res, err := NewHeadersEvaluator(s).Evaluate(t.Context(), &Request{
				Policy: &tc.policy,
				HTTP: RequestHTTP{
					Method:  http.MethodGet,
					URL:     "https://from.example.com",
					Headers: tc.src,
				},
			}, rego.EvalTime(now))
			require.NoError(t, err)
			var want []string
			if tc.jwtAssertionFor != "" {
				want = []string{tc.jwtAssertionFor}
			}
			assert.Equal(t, want, res.Headers.Values(jwtForKey))
			assert.Equal(t, tc.removed, slices.Contains(res.HeadersToRemove, jwtForKey),
				"caller's %s header removed", jwtForKey)
		})
	}
}

func TestHeadersEvaluator_JWTGroupsFilter(t *testing.T) {
	t.Parallel()

	privateJWK, _ := newJWK(t)

	// Create some user and groups data.
	var records []proto.Message
	groupsCount := 50
	for i := 1; i <= groupsCount; i++ {
		id := fmt.Sprint(i)
		records = append(records, newDirectoryGroupRecord(directory.Group{ID: id, Name: "GROUP-" + id}))
	}
	for i := 1; i <= 10; i++ {
		id := fmt.Sprintf("USER-%d", i)
		// User 1 will be in every group, user 2 in every other group, user 3 in every third group, etc.
		var groups []string
		for j := i; j <= groupsCount; j += i {
			groups = append(groups, fmt.Sprint(j))
		}
		records = append(records,
			&session.Session{Id: fmt.Sprintf("SESSION-%d", i), UserId: id},
			newDirectoryUserRecord(directory.User{ID: id, GroupIDs: groups}),
		)
	}
	// Also add a user session with an upstream "groups" claim from the IdP.
	records = append(records,
		&session.Session{Id: "SESSION-11", UserId: "USER-11", Claims: map[string]*structpb.ListValue{
			"groups": newList("foo", "bar", "baz"),
		}},
	)

	cases := []struct {
		name         string
		globalFilter []string
		routeFilter  []string
		sessionID    string
		expected     []any
		removed      int
	}{
		{"global filter 1", []string{"42", "1"}, nil, "SESSION-1", []any{"1", "42", "GROUP-1", "GROUP-42"}, 48},
		{"global filter 2", []string{"42", "1"}, nil, "SESSION-2", []any{"42", "GROUP-42"}, 24},
		{"route filter 1", nil, []string{"42", "1"}, "SESSION-1", []any{"1", "42", "GROUP-1", "GROUP-42"}, 48},
		{"route filter 2", nil, []string{"42", "1"}, "SESSION-2", []any{"42", "GROUP-42"}, 24},
		{"both filters 1", []string{"1"}, []string{"42"}, "SESSION-1", []any{"1", "42", "GROUP-1", "GROUP-42"}, 48},
		{"both filters 2", []string{"1"}, []string{"42"}, "SESSION-2", []any{"42", "GROUP-42"}, 24},
		{"cannot filter by name", []string{"GROUP-1"}, nil, "SESSION-1", []any{}, 50},
		{"overlapping", []string{"1"}, []string{"1"}, "SESSION-1", []any{"1", "GROUP-1"}, 49},
		{"empty route filter", []string{"1", "2", "3"}, []string{}, "SESSION-1", []any{"1", "2", "3", "GROUP-1", "GROUP-2", "GROUP-3"}, 47},
		{
			"no filtering", nil, nil, "SESSION-10",
			[]any{"10", "20", "30", "40", "50", "GROUP-10", "GROUP-20", "GROUP-30", "GROUP-40", "GROUP-50"},
			0,
		},
		// filtering has no effect on groups from an IdP "groups" claim
		{"groups claim", []string{"foo", "quux"}, nil, "SESSION-11", []any{"foo", "bar", "baz"}, 0},
	}

	ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier(records...))
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			store := store.New()
			store.UpdateSigningKey(privateJWK)
			store.UpdateJWTGroupsFilter(config.NewJWTGroupsFilter(c.globalFilter))
			req := &Request{Session: RequestSession{ID: c.sessionID}, PassIdentityHeaders: true}
			if c.routeFilter != nil {
				req.Policy = &config.Policy{
					JWTGroupsFilter: config.NewJWTGroupsFilter(c.routeFilter),
				}
			}
			e := NewHeadersEvaluator(store)
			resp, err := e.Evaluate(ctx, req)
			require.NoError(t, err)
			decoded := decodeJWTAssertion(t, resp.Headers)
			assert.Equal(t, c.expected, decoded["groups"])
			if c.removed > 0 {
				assert.Equal(t, c.removed, resp.AdditionalLogFields[logfields.AuthorizeLogFieldRemovedGroupsCount])
			} else {
				assert.Nil(t, resp.AdditionalLogFields[logfields.AuthorizeLogFieldRemovedGroupsCount])
			}
		})
	}
}

func TestCommaSeparatedList(t *testing.T) {
	t.Parallel()

	cases := []struct {
		label  string
		input  []string
		output string
	}{
		{"nil", nil, ""},
		{"empty", []string{}, ""},
		{"ok", []string{"foo", "bar", "baz"}, "foo,bar,baz"},
		{"scrubbed_1", []string{"foo", "bar", ",baz", "quux", "fizz,buzz"}, "foo,bar,quux"},
		{"scrubbed_2", []string{"foo,", "bar", "baz", "qu,ux", "fizzbuzz"}, "bar,baz,fizzbuzz"},
		{"all scrubbed", []string{"foo,", ",bar", "ba,z"}, ""},
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			originalInput := slices.Clone(c.input)

			actual := commaSeparatedList(c.input)
			assert.Equal(t, c.output, actual)
			assert.Equal(t, originalInput, c.input) // should not mutate the input
		})
	}
}

func newJWK(t testing.TB) (privateJWK, publicJWK *jose.JSONWebKey) {
	t.Helper()
	signingKey, err := cryptutil.NewSigningKey()
	require.NoError(t, err)
	encodedSigningKey, err := cryptutil.EncodePrivateKey(signingKey)
	require.NoError(t, err)
	privateJWK, err = cryptutil.PrivateJWKFromBytes(encodedSigningKey)
	require.NoError(t, err)
	publicJWK, err = cryptutil.PublicJWKFromBytes(encodedSigningKey)
	require.NoError(t, err)
	return
}

func decodeJWTAssertion(t *testing.T, headers http.Header) map[string]any {
	jwtHeader := headers.Get("X-Pomerium-Jwt-Assertion")
	// Make sure the 'iat' and 'exp' claims can be parsed as an integer. We
	// need to do some explicit decoding in order to be able to verify
	// this, as by default json.Unmarshal() will make no distinction
	// between numeric formats.
	d := json.NewDecoder(bytes.NewReader(decodeJWSPayload(t, jwtHeader)))
	d.UseNumber()
	var m map[string]any
	err := d.Decode(&m)
	require.NoError(t, err)
	return m
}

func decodeJWSPayload(t *testing.T, jws string) []byte {
	t.Helper()

	// A compact JWS string should consist of three base64-encoded values,
	// separated by a '.' character. The payload is the middle one of these.
	// cf. https://www.rfc-editor.org/rfc/rfc7515#section-7.1
	parts := strings.Split(jws, ".")
	require.Equal(t, 3, len(parts), "jws should have 3 parts: %s", jws)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	return payload
}

func newDirectoryGroupRecord(directoryGroup directory.Group) *databroker.Record {
	m := map[string]any{}
	bs, _ := json.Marshal(directoryGroup)
	_ = json.Unmarshal(bs, &m)
	s, _ := structpb.NewStruct(m)
	return storage.NewStaticRecord(directory.GroupRecordType, s)
}

func newDirectoryUserRecord(directoryUser directory.User) *databroker.Record {
	m := map[string]any{}
	bs, _ := json.Marshal(directoryUser)
	_ = json.Unmarshal(bs, &m)
	s, _ := structpb.NewStruct(m)
	return storage.NewStaticRecord(directory.UserRecordType, s)
}

func newList(v ...any) *structpb.ListValue {
	lv, _ := structpb.NewList(v)
	return lv
}

var _ store.MCPAccessTokenProvider = (*mockMCPAccessTokenProvider)(nil)

type mockMCPAccessTokenProvider struct {
	sessionToken      string
	sessionTokenError error
}

func (m *mockMCPAccessTokenProvider) GetCrossHostAccessToken(_ string, _ time.Time) (string, error) {
	if m.sessionTokenError != nil {
		return "", m.sessionTokenError
	}
	return m.sessionToken, nil
}

func signTestJWT(t *testing.T, key *jose.JSONWebKey, sub string, exp time.Time) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(key.Algorithm),
		Key:       key.Key,
	}, new(jose.SignerOptions).WithType("JWT").WithHeader("kid", key.KeyID))
	require.NoError(t, err)
	rawJWT, err := jwt.Signed(signer).Claims(jwt.Claims{
		Subject:  sub,
		IssuedAt: jwt.NewNumericDate(exp.Add(-5 * time.Minute)),
		Expiry:   jwt.NewNumericDate(exp),
	}).Serialize()
	require.NoError(t, err)
	return rawJWT
}
