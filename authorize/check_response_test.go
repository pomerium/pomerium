package authorize

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/authorize/evaluator"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	hpke_handlers "github.com/pomerium/pomerium/pkg/hpke/handlers"
	"github.com/pomerium/pomerium/pkg/policy/criteria"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/telemetry/requestid"
)

func mustID(v any) jsonrpc.ID {
	id, err := jsonrpc.MakeID(v)
	if err != nil {
		panic(err)
	}
	return id
}

func TestAuthorize_handleResult(t *testing.T) {
	t.Parallel()

	opt := config.NewDefaultOptions()
	opt.DataBroker.ServiceURL = "https://databroker.example.com"
	opt.SharedKey = "E8wWIMnihUx+AUfRegAQDNs8eRb3UrB5G3zlJW9XJDM="

	hpkePrivateKey, err := opt.GetHPKEPrivateKey()
	require.NoError(t, err)

	authnSrv := httptest.NewServer(hpke_handlers.HPKEPublicKeyHandler(hpkePrivateKey.PublicKey()))
	t.Cleanup(authnSrv.Close)
	opt.AuthenticateURLString = authnSrv.URL

	a, err := New(t.Context(), config.New(opt))
	require.NoError(t, err)

	t.Run("user-unauthenticated", func(t *testing.T) {
		res, err := a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{},
			&evaluator.Result{
				Allow: evaluator.NewRuleResult(false, criteria.ReasonUserUnauthenticated),
			})
		assert.NoError(t, err)
		assert.Equal(t, 302, int(res.GetDeniedResponse().GetStatus().GetCode()))

		res, err = a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{},
			&evaluator.Result{
				Deny: evaluator.NewRuleResult(false, criteria.ReasonUserUnauthenticated),
			})
		assert.NoError(t, err)
		assert.Equal(t, 302, int(res.GetDeniedResponse().GetStatus().GetCode()))
	})
	t.Run("device-unauthenticated", func(t *testing.T) {
		res, err := a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{},
			&evaluator.Result{
				Allow: evaluator.NewRuleResult(false, criteria.ReasonDeviceUnauthenticated),
			})
		assert.NoError(t, err)
		assert.Equal(t, 302, int(res.GetDeniedResponse().GetStatus().GetCode()))

		t.Run("webauthn path", func(t *testing.T) {
			res, err := a.handleResult(t.Context(),
				&envoy_service_auth_v3.CheckRequest{
					Attributes: &envoy_service_auth_v3.AttributeContext{
						Request: &envoy_service_auth_v3.AttributeContext_Request{
							Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
								Path: "/.pomerium/webauthn",
							},
						},
					},
				},
				&evaluator.Request{},
				&evaluator.Result{
					Allow: evaluator.NewRuleResult(true, criteria.ReasonPomeriumRoute),
					Deny:  evaluator.NewRuleResult(false, criteria.ReasonDeviceUnauthenticated),
				})
			assert.NoError(t, err)
			assert.NotNil(t, res.GetOkResponse())
		})
	})
	t.Run("invalid-client-certificate", func(t *testing.T) {
		// Even if the user is unauthenticated, if a client certificate was required and an invalid
		// certificate was provided, access should be denied (no login redirect).
		res, err := a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{},
			&evaluator.Result{
				Allow: evaluator.NewRuleResult(false, criteria.ReasonUserUnauthenticated),
				Deny:  evaluator.NewRuleResult(true, criteria.ReasonInvalidClientCertificate),
			})
		assert.NoError(t, err)
		assert.Equal(t, 495, int(res.GetDeniedResponse().GetStatus().GetCode()))
	})
	t.Run("client-certificate-required", func(t *testing.T) {
		// Likewise, if a client certificate was required and no certificate
		// was presented, access should be denied (no login redirect).
		res, err := a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{},
			&evaluator.Result{
				Allow: evaluator.NewRuleResult(false, criteria.ReasonUserUnauthenticated),
				Deny:  evaluator.NewRuleResult(true, criteria.ReasonClientCertificateRequired),
			})
		assert.NoError(t, err)
		assert.Equal(t, 495, int(res.GetDeniedResponse().GetStatus().GetCode()))
	})
	t.Run("mcp-route-user-unauthenticated, mcp flag is on", func(t *testing.T) {
		opt.RuntimeFlags[config.RuntimeFlagMCP] = true
		res, err := a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{
				HTTP:   evaluator.RequestHTTP{Host: "example.com"},
				Policy: &config.Policy{MCP: &config.MCP{Server: &config.MCPServer{}}},
			},
			&evaluator.Result{
				Allow: evaluator.NewRuleResult(false, criteria.ReasonUserUnauthenticated),
			})
		assert.NoError(t, err)
		assert.Equal(t, 401, int(res.GetDeniedResponse().GetStatus().GetCode()))
		assertContainsHeaderValue(t,
			"Www-Authenticate",
			`Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource"`,
			res.GetDeniedResponse().GetHeaders())
		assert.Contains(t, res.GetDeniedResponse().GetBody(),
			"This is an MCP route. It is not meant to be accessed directly in the browser.")
	})
	t.Run("mcp-route-user-unauthenticated with path, mcp flag is on", func(t *testing.T) {
		opt.RuntimeFlags[config.RuntimeFlagMCP] = true
		res, err := a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{
				HTTP:   evaluator.RequestHTTP{Host: "example.com", Path: "/mcp"},
				Policy: &config.Policy{MCP: &config.MCP{Server: &config.MCPServer{}}},
			},
			&evaluator.Result{
				Allow: evaluator.NewRuleResult(false, criteria.ReasonUserUnauthenticated),
			})
		assert.NoError(t, err)
		assert.Equal(t, 401, int(res.GetDeniedResponse().GetStatus().GetCode()))
		assertContainsHeaderValue(t,
			"Www-Authenticate",
			`Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource/mcp"`,
			res.GetDeniedResponse().GetHeaders())
	})
	t.Run("mcp-route-user-unauthenticated, mcp flag is off", func(t *testing.T) {
		opt.RuntimeFlags[config.RuntimeFlagMCP] = false
		res, err := a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{
				Policy: &config.Policy{MCP: &config.MCP{Server: &config.MCPServer{}}},
			},
			&evaluator.Result{
				Allow: evaluator.NewRuleResult(false, criteria.ReasonUserUnauthenticated),
			})
		assert.NoError(t, err)
		assert.Equal(t, 302, int(res.GetDeniedResponse().GetStatus().GetCode()))
	})
	t.Run("mcp-route-unauthenticated, mcp flag is on", func(t *testing.T) {
		opt.RuntimeFlags[config.RuntimeFlagMCP] = true
		res, err := a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{
				HTTP:   evaluator.RequestHTTP{Host: "example.com"},
				Policy: &config.Policy{MCP: &config.MCP{Server: &config.MCPServer{}}},
			},
			&evaluator.Result{
				Allow: evaluator.NewRuleResult(false),
			})
		assert.NoError(t, err)
		assert.Equal(t, 401, int(res.GetDeniedResponse().GetStatus().GetCode()))
		assertContainsHeaderValue(t,
			"Www-Authenticate",
			`Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource"`,
			res.GetDeniedResponse().GetHeaders())
		assert.Contains(t, res.GetDeniedResponse().GetBody(),
			"This is an MCP route. It is not meant to be accessed directly in the browser.")
	})
	t.Run("mcp-route-unauthenticated with path, mcp flag is on", func(t *testing.T) {
		opt.RuntimeFlags[config.RuntimeFlagMCP] = true
		res, err := a.handleResult(t.Context(),
			&envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{
				HTTP:   evaluator.RequestHTTP{Host: "example.com", Path: "/api/mcp/v1"},
				Policy: &config.Policy{MCP: &config.MCP{Server: &config.MCPServer{}}},
			},
			&evaluator.Result{
				Allow: evaluator.NewRuleResult(false),
			})
		assert.NoError(t, err)
		assert.Equal(t, 401, int(res.GetDeniedResponse().GetStatus().GetCode()))
		assertContainsHeaderValue(t,
			"Www-Authenticate",
			`Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource/api/mcp/v1"`,
			res.GetDeniedResponse().GetHeaders())
	})
	t.Run("mcp-route-denied", func(t *testing.T) {
		ctx := t.Context()
		ctx = requestid.WithValue(ctx, "test-request-id-123")

		res, err := a.handleResultDenied(ctx,
			&envoy_service_auth_v3.CheckRequest{
				Attributes: &envoy_service_auth_v3.AttributeContext{
					Request: &envoy_service_auth_v3.AttributeContext_Request{
						Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
							Body: `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"forbidden_tool","arguments":{"query":"SELECT * FROM secret_data"}}}`,
						},
					},
				},
			},
			&evaluator.Request{
				Policy: &config.Policy{
					MCP: &config.MCP{Server: &config.MCPServer{}},
				},
				MCP: evaluator.RequestMCP{
					ID:     mustID(42.0),
					Method: "tools/call",
					ToolCall: &evaluator.RequestMCPToolCall{
						Name:      "forbidden_tool",
						Arguments: map[string]any{"query": "SELECT * FROM secret_data"},
					},
				},
			},
			criteria.Reasons{criteria.ReasonMCPToolNoMatch: {}},
		)
		assert.NoError(t, err)
		assert.NotNil(t, res)

		assert.NotNil(t, res.GetDeniedResponse())
		assert.Equal(t, int32(200), int32(res.GetDeniedResponse().GetStatus().GetCode())) // MCP uses 200 OK with JSON-RPC error

		body := res.GetDeniedResponse().GetBody()
		var rpcResp struct {
			JSONRPC string `json:"jsonrpc"`
			ID      int    `json:"id"`
			Error   struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
				Data    struct {
					RequestID string `json:"request_id"`
				} `json:"data"`
			} `json:"error"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &rpcResp))
		assert.Equal(t, "2.0", rpcResp.JSONRPC)
		assert.Equal(t, 42, rpcResp.ID)
		assert.Equal(t, -32602, rpcResp.Error.Code)
		assert.Contains(t, rpcResp.Error.Message, "access denied")
		assert.Contains(t, rpcResp.Error.Message, "test-request-id-123")
		assert.Equal(t, "test-request-id-123", rpcResp.Error.Data.RequestID)

		headers := res.GetDeniedResponse().GetHeaders()

		var contentTypeFound, cacheControlFound, corsOriginFound bool
		for _, header := range headers {
			switch header.GetHeader().GetKey() {
			case "Content-Type":
				assert.Equal(t, "application/json", header.GetHeader().GetValue())
				contentTypeFound = true
			case "Cache-Control":
				assert.Equal(t, "no-cache", header.GetHeader().GetValue())
				cacheControlFound = true
			case "Access-Control-Allow-Origin":
				assert.Equal(t, "*", header.GetHeader().GetValue())
				corsOriginFound = true
			}
		}
		assert.True(t, contentTypeFound, "Content-Type header should be set")
		assert.True(t, cacheControlFound, "Cache-Control header should be set")
		assert.True(t, corsOriginFound, "CORS Access-Control-Allow-Origin header should be set")
	})
	t.Run("mcp-route-denied-zero-id", func(t *testing.T) {
		ctx := requestid.WithValue(t.Context(), "zero-id-test")
		res := deniedResponseForMCP(ctx, mustID(0.0))
		body := res.GetDeniedResponse().GetBody()
		assert.Contains(t, body, `"id":0`)
		assert.Contains(t, body, "zero-id-test")
	})
	t.Run("mcp-request-with-tool-call-denied", func(t *testing.T) {
		ctx := t.Context()
		ctx = requestid.WithValue(ctx, "integration-test-789")

		res, err := a.handleResult(ctx,
			&envoy_service_auth_v3.CheckRequest{
				Attributes: &envoy_service_auth_v3.AttributeContext{
					Request: &envoy_service_auth_v3.AttributeContext_Request{
						Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
							Body: `{"jsonrpc":"2.0","id":789,"method":"tools/call","params":{"name":"admin_tool","arguments":{"action":"delete_all"}}}`,
						},
					},
				},
			},
			&evaluator.Request{
				Policy: &config.Policy{
					MCP: &config.MCP{Server: &config.MCPServer{}},
				},
				MCP: evaluator.RequestMCP{
					ID:     mustID(789.0),
					Method: "tools/call",
					ToolCall: &evaluator.RequestMCPToolCall{
						Name:      "admin_tool",
						Arguments: map[string]any{"action": "delete_all"},
					},
				},
			},
			&evaluator.Result{
				Deny: evaluator.NewRuleResult(true, criteria.ReasonMCPToolNoMatch),
			},
		)

		assert.NoError(t, err)
		assert.NotNil(t, res)

		deniedResp := res.GetDeniedResponse()
		assert.NotNil(t, deniedResp)
		assert.Equal(t, int32(200), int32(deniedResp.GetStatus().GetCode()))

		body := deniedResp.GetBody()
		assert.Contains(t, body, `"jsonrpc":"2.0"`)
		assert.Contains(t, body, `"id":789`)
		assert.Contains(t, body, `"error"`)
		assert.Contains(t, body, "integration-test-789")

		headers := deniedResp.GetHeaders()
		var foundContentType bool
		for _, header := range headers {
			if header.GetHeader().GetKey() == "Content-Type" {
				assert.Equal(t, "application/json", header.GetHeader().GetValue())
				foundContentType = true
				break
			}
		}
		assert.True(t, foundContentType, "Content-Type header should be application/json for MCP responses")
	})
}

func TestAuthorize_okResponse(t *testing.T) {
	t.Parallel()

	a := &Authorize{}
	tests := []struct {
		name  string
		reply *evaluator.Result
		want  *envoy_service_auth_v3.CheckResponse
	}{
		{
			"ok reply",
			&evaluator.Result{Allow: evaluator.NewRuleResult(true)},
			&envoy_service_auth_v3.CheckResponse{
				Status: &status.Status{Code: 0, Message: "OK"},
			},
		},
		{
			"ok reply with headers to remove",
			&evaluator.Result{
				Allow:           evaluator.NewRuleResult(true),
				HeadersToRemove: []string{"x-header-to-remove"},
			},
			&envoy_service_auth_v3.CheckResponse{
				Status: &status.Status{Code: 0, Message: "OK"},
				HttpResponse: &envoy_service_auth_v3.CheckResponse_OkResponse{
					OkResponse: &envoy_service_auth_v3.OkHttpResponse{
						HeadersToRemove: []string{"x-header-to-remove"},
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := a.okResponse(nil, tc.reply)
			assert.Equal(t, tc.want.Status.Code, got.Status.Code)
			assert.Equal(t, tc.want.Status.Message, got.Status.Message)
			want, _ := protojson.Marshal(tc.want.GetOkResponse())
			testutil.AssertProtoJSONEqual(t, string(want), got.GetOkResponse())
		})
	}
}

func TestAuthorize_okResponseDynamicMetadata(t *testing.T) {
	t.Parallel()

	a := &Authorize{}
	got := a.okResponse(nil, &evaluator.Result{
		Allow: evaluator.NewRuleResult(true),
		DynamicMetadata: map[string]*structpb.Value{
			"key": structpb.NewStringValue("value"),
		},
	})
	testutil.AssertProtoJSONEqual(t, `{"key": "value"}`, got.GetDynamicMetadata())
}

func TestAuthorize_deniedResponse(t *testing.T) {
	t.Parallel()

	a := &Authorize{}
	a.currentConfig.Store(config.New(&config.Options{
		Policies: []config.Policy{{
			From: "https://example.com",
			SubPolicies: []config.SubPolicy{{
				Rego: []string{"allow = true"},
			}},
		}},
	}))
	a.state.Store(new(authorizeState))

	t.Run("json", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		ctx = requestid.WithValue(ctx, "REQUESTID")

		res, err := a.deniedResponse(ctx, &envoy_service_auth_v3.CheckRequest{
			Attributes: &envoy_service_auth_v3.AttributeContext{
				Request: &envoy_service_auth_v3.AttributeContext_Request{
					Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
						Headers: map[string]string{
							"Accept": "application/json",
						},
					},
				},
			},
		}, http.StatusBadRequest, "ERROR", nil)
		assert.NoError(t, err)
		testutil.AssertProtoJSONEqual(t, `{
			"deniedResponse": {
				"body": "{\"error\":\"ERROR\",\"request_id\":\"REQUESTID\"}",
				"headers": [
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "Content-Type", "value": "application/json" }
					}
				],
				"status": {
					"code": "BadRequest"
				}
			},
			"status": {
				"code": 7,
				"message": "Access Denied"
			}
		}`, res)
	})

	t.Run("grpc", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		ctx = requestid.WithValue(ctx, "REQUESTID")

		res, err := a.deniedResponse(ctx, &envoy_service_auth_v3.CheckRequest{
			Attributes: &envoy_service_auth_v3.AttributeContext{
				Request: &envoy_service_auth_v3.AttributeContext_Request{
					Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
						Headers: map[string]string{
							"content-type": "application/grpc+json",
						},
					},
				},
			},
		}, http.StatusBadRequest, "ERROR", nil)
		assert.NoError(t, err)
		testutil.AssertProtoJSONEqual(t, `{
			"deniedResponse": {
				"headers": [
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "Content-Type", "value": "application/grpc+json" }
					},
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "grpc-message", "value": "ERROR" }
					},
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "grpc-status", "value": "13" }
					}
				],
				"status": {
					"code": "BadRequest"
				}
			},
			"status": {
				"code": 7,
				"message": "Access Denied"
			}
		}`, res)
	})

	t.Run("grpc-web", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		ctx = requestid.WithValue(ctx, "REQUESTID")

		res, err := a.deniedResponse(ctx, &envoy_service_auth_v3.CheckRequest{
			Attributes: &envoy_service_auth_v3.AttributeContext{
				Request: &envoy_service_auth_v3.AttributeContext_Request{
					Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
						Headers: map[string]string{
							"content-type": "application/grpc-web-text",
						},
					},
				},
			},
		}, http.StatusBadRequest, "ERROR", nil)
		assert.NoError(t, err)
		testutil.AssertProtoJSONEqual(t, `{
			"deniedResponse": {
				"headers": [
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "Content-Type", "value": "application/grpc-web+json" }
					},
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "grpc-message", "value": "ERROR" }
					},
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "grpc-status", "value": "13" }
					}
				],
				"status": {
					"code": "BadRequest"
				}
			},
			"status": {
				"code": 7,
				"message": "Access Denied"
			}
		}`, res)
	})

	t.Run("kubernetes", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		ctx = requestid.WithValue(ctx, "REQUESTID")

		for _, tc := range []struct {
			code   int32
			reason string

			expectedMessage    string
			expectedReason     string
			expectedStatusCode string
		}{
			{401, "Unauthorized", "Unauthorized", "Unauthorized", `"Unauthorized"`},
			{403, "Forbidden", "Forbidden", "Forbidden", `"Forbidden"`},
			{404, "Not Found", "Not Found", "NotFound", `"NotFound"`},
			{400, "Bad Request", "Bad Request", "", `"BadRequest"`},
			{450, "", "your device fails to meet the requirements necessary to access this page, please contact your administrator for assistance", "Unauthorized", `450`},
			{495, "", "a valid client certificate is required to access this page", "Unauthorized", `495`},
			{500, "Internal Server Error", "Internal Server Error", "", `"InternalServerError"`},
		} {
			res, err := a.deniedResponse(ctx, &envoy_service_auth_v3.CheckRequest{
				Attributes: &envoy_service_auth_v3.AttributeContext{
					Request: &envoy_service_auth_v3.AttributeContext_Request{
						Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
							Headers: map[string]string{
								"Accept":     "application/json",
								"User-Agent": "kubectl/vX.Y.Z (linux/amd64) kubernetes/000000",
							},
						},
					},
				},
			}, tc.code, tc.reason, nil)
			assert.NoError(t, err)
			testutil.AssertProtoJSONEqual(t, fmt.Sprintf(`{
			"deniedResponse": {
				"body": "{\"apiVersion\":\"v1\",\"code\":%[1]d,\"kind\":\"Status\",\"message\":\"%[2]s\",\"reason\":\"%[3]s\",\"status\":\"Failure\"}",
				"headers": [
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "Content-Type", "value": "application/json" }
					}
				],
				"status": {
					"code": %[4]s
				}
			},
			"status": {
				"code": 7,
				"message": "Access Denied"
			}
		}`, tc.code, tc.expectedMessage, tc.expectedReason, tc.expectedStatusCode), res)
		}
	})

	t.Run("html", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		ctx = requestid.WithValue(ctx, "REQUESTID")

		res, err := a.deniedResponse(ctx, &envoy_service_auth_v3.CheckRequest{}, http.StatusBadRequest, "ERROR", nil)
		assert.NoError(t, err)
		assert.Contains(t, res.GetDeniedResponse().GetBody(), "<!DOCTYPE html>")
		res.HttpResponse.(*envoy_service_auth_v3.CheckResponse_DeniedResponse).DeniedResponse.Body = ""
		testutil.AssertProtoJSONEqual(t, `{
			"deniedResponse": {
				"headers": [
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "Content-Type", "value": "text/html; charset=UTF-8" }
					},
					{
						"appendAction": "OVERWRITE_IF_EXISTS_OR_ADD",
						"header": { "key": "X-Pomerium-Intercepted-Response", "value": "true" }
					}
				],
				"status": {
					"code": "BadRequest"
				}
			},
			"status": {
				"code": 7,
				"message": "Access Denied"
			}
		}`, res)
	})
}

func mustParseWeightedURLs(t *testing.T, urls ...string) []config.WeightedURL {
	wu, err := config.ParseWeightedUrls(urls...)
	require.NoError(t, err)
	return wu
}

func assertContainsHeaderValue(t *testing.T, key, value string, headers []*envoy_config_core_v3.HeaderValueOption) {
	t.Helper()
	for _, h := range headers {
		if h.Header.Key == key {
			assert.Equal(t, value, h.Header.Value)
			return
		}
	}
	t.Errorf("header with key %q not found in headers", key)
}

func TestShouldRedirect(t *testing.T) {
	t.Parallel()

	mcpPolicy := &config.Policy{MCP: &config.MCP{Server: &config.MCPServer{}}}
	cases := []struct {
		name    string
		mcpFlag bool
		policy  *config.Policy
		path    string
		headers map[string]string
		want    bool
	}{
		{name: "empty", want: true},
		{name: "mcp flag on non-mcp route", mcpFlag: true, want: true},
		{name: "mcp flag on mcp route", mcpFlag: true, policy: mcpPolicy, want: false},
		{name: "mcp flag off mcp route", mcpFlag: false, policy: mcpPolicy, want: true},
		{name: "grpc", headers: map[string]string{"content-type": "application/grpc"}, want: false},
		{name: "grpc+json", headers: map[string]string{"content-type": "application/grpc+json"}, want: false},
		{name: "grpc-web-text", headers: map[string]string{"content-type": "application/grpc-web-text"}, want: false},
		{name: "grpc-web+json", headers: map[string]string{"content-type": "application/grpc-web+json"}, want: false},
		{name: "json", headers: map[string]string{"accept": "application/json"}, want: false},
		{name: "html", headers: map[string]string{"accept": "text/html"}, want: true},
		{name: "accept wildcard", headers: map[string]string{"accept": "*/*"}, want: true},
		{name: "x-pomerium-authorization", headers: map[string]string{"x-pomerium-authorization": "jwt"}, want: false},
		{name: "authorization pomerium", headers: map[string]string{"authorization": "Pomerium jwt"}, want: false},
		{name: "authorization bearer pomerium", headers: map[string]string{"authorization": "Bearer Pomerium-jwt"}, want: false},
		{name: "authorization bearer other", headers: map[string]string{"authorization": "Bearer TOKEN"}, want: true},
		{name: "session query", path: "/x?pomerium_session=jwt", want: false},
		{name: "other query", path: "/x?not_pomerium_session=jwt", want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := config.New(config.NewDefaultOptions())
			cfg.Options.RuntimeFlags[config.RuntimeFlagMCP] = tc.mcpFlag
			req := &envoy_service_auth_v3.CheckRequest{
				Attributes: &envoy_service_auth_v3.AttributeContext{
					Request: &envoy_service_auth_v3.AttributeContext_Request{
						Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
							Path:    tc.path,
							Headers: tc.headers,
						},
					},
				},
			}
			assert.Equal(t, tc.want, ShouldRedirect(cfg, req, &evaluator.Request{Policy: tc.policy}))
		})
	}
}

// Without a client certificate there is nothing to wait for or to register.
func TestClientCertificateFirst(t *testing.T) {
	opts := config.NewDefaultOptions()
	opts.AuthenticateURLString = "https://auth.example.com"
	opts.DataBroker.ServiceURL = "https://databroker.example.com"
	opts.SharedKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	a, err := New(t.Context(), config.New(opts))
	require.NoError(t, err)
	for _, other := range []criteria.Reason{criteria.ReasonDataUnavailable, criteria.ReasonDeviceUnauthenticated, criteria.ReasonDeviceUnauthorized} {
		res, err := a.handleResult(t.Context(), &envoy_service_auth_v3.CheckRequest{},
			&evaluator.Request{Policy: new(config.Policy)},
			&evaluator.Result{Deny: evaluator.NewRuleResult(true, criteria.ReasonClientCertificateRequired, other)})
		require.NoError(t, err)
		assert.EqualValues(t, httputil.StatusInvalidClientCertificate, res.GetDeniedResponse().GetStatus().GetCode())
	}
}

type failingQuerier struct {
	storage.Querier
	recordType string
}

func (q failingQuerier) Query(ctx context.Context, req *databroker.QueryRequest, opts ...grpc.CallOption) (*databroker.QueryResponse, error) {
	if req.GetType() == q.recordType {
		return nil, errors.New("storage is down")
	}
	return q.Querier.Query(ctx, req, opts...)
}

// While a source is down, a browser is redirected only if that could help.
func TestRedirectsDuringOutage(t *testing.T) {
	t.Parallel()

	ctx := storage.WithQuerier(t.Context(), failingQuerier{
		Querier: storage.NewStaticQuerier(
			&session.Session{Id: "s", UserId: "u"}, &user.User{Id: "u", Email: "alice@example.com"},
			&session.Session{Id: "unverified", UserId: "u", Claims: map[string]*structpb.ListValue{
				"email_verified": {Values: []*structpb.Value{structpb.NewBoolValue(false)}},
			}},
			&session.Session{Id: "unapproved", UserId: "u", DeviceCredentials: []*session.Session_DeviceCredential{
				{TypeId: "any", Credential: &session.Session_DeviceCredential_Id{Id: "c"}},
			}},
			&device.Credential{Id: "c", EnrollmentId: "e"}, &device.Enrollment{Id: "e"},
		),
		recordType: "example.com/tor",
	})
	const signedInPPL = "- allow: {and: [{authenticated_user: true}]}\n"
	const devicePPL = signedInPPL + "- deny: {not: [{device: {approved: true}}]}\n"
	const deviceCEL = "- allow: user.authenticated\n- deny: '!device.approved'\n"
	for _, tc := range []struct {
		source, sessionID string
		status            int
	}{
		{`allow: has(data.tor) || user.email == "alice@example.com"`, "", http.StatusFound},
		{`allow: has(data.tor) || device.approved`, "s", http.StatusFound},
		{"- allow: 'true'\n- deny: has(data.tor) || \"contractors\" in user.groups.ids", "", http.StatusFound},
		{"- allow: 'true'\n- deny: has(data.tor) && user.authenticated", "", http.StatusFound},
		{"- allow: 'true'\n- deny: '(has(data.tor) || \"contractors\" in user.groups.ids) == true'", "", http.StatusFound},
		{"- allow: 'true'\n- deny: 'user.authenticated ? has(data.tor) : true'", "", http.StatusFound},
		{"- allow: 'true'\n- deny: '[has(data.tor), user.id == \"u\"].exists(x, x)'", "", http.StatusFound},
		{"- allow: user.authenticated\n- deny: has(data.tor) && device.registered", "s", http.StatusFound},
		{"- allow: user.authenticated\n- deny: device.registered", "s", http.StatusFound},

		{"- allow: has(data.tor)\n- deny: user.email == \"evil@example.com\"", "", http.StatusServiceUnavailable},
		{"- allow: has(data.tor)\n- deny: '!device.approved'", "s", http.StatusServiceUnavailable},
		{"- allow: user.domain == \"example.com\"\n- deny: '!device.approved'", "unverified", http.StatusForbidden},
		{"- allow: user.domain == \"example.com\"\n- deny: '!device.approved'", "s", http.StatusFound},
		{"- allow: user.domain == \"example.com\"\n- deny: '!device.approved'", "unapproved", httputil.StatusDeviceUnauthorized},
		{"- allow: user.domain == \"other.com\"\n- deny: '!device.approved'", "unapproved", http.StatusForbidden},
		{"- allow: int(http.header(\"X-Level\")) > 3\n- deny: user.email == \"evil@example.com\"", "", http.StatusForbidden},

		{"- allow: has(data.tor)\n- deny: '!device.approved'", "unapproved", httputil.StatusDeviceUnauthorized},
		{"allow: has(data.tor) && device.approved", "unapproved", httputil.StatusDeviceUnauthorized},
		{"allow: has(data.tor) && device.approved", "s", http.StatusFound},
		{"- allow: user.authenticated\n- deny: http.method == \"GET\"", "", http.StatusForbidden},

		{"allow: 'user.authenticated ? !ssh.access_approved : false'", "", http.StatusFound},
		{"- allow: user.authenticated\n- deny: 'user.authenticated ? ssh.access_approved : true'", "", http.StatusFound},
		{"allow: 'user.authenticated ? false : true'", "", http.StatusFound},
		{"allow: '{\"a\": has(data.tor), \"b\": user.authenticated}[\"b\"]'", "", http.StatusFound},
		{"allow: '{\"a\": has(data.tor), \"b\": user.authenticated}.b'", "", http.StatusFound},

		{devicePPL, "s", http.StatusFound},
		{devicePPL, "", http.StatusFound},
		{devicePPL, "unapproved", httputil.StatusDeviceUnauthorized},
		{deviceCEL + "- deny: has(data.tor)", "s", http.StatusServiceUnavailable},
		{deviceCEL + "- deny: has(data.tor)", "", http.StatusServiceUnavailable},
		{deviceCEL + "- deny: has(data.tor)", "unapproved", httputil.StatusDeviceUnauthorized},
		{deviceCEL + "- deny: http.method == \"POST\"", "unapproved", httputil.StatusDeviceUnauthorized},
	} {
		opts := config.NewDefaultOptions()
		opts.AuthenticateURLString = "https://auth.example.com"
		opts.DataBroker.ServiceURL = "https://databroker.example.com"
		opts.SharedKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		opts.CookieSecret = opts.SharedKey
		opts.DataSources = []config.DataSource{{Name: "tor", RecordType: "example.com/tor", ForeignKey: "request.ip"}}
		route := config.Policy{From: "https://app.example.com", To: mustParseWeightedURLs(t, "https://b.example.com"), SubPolicies: []config.SubPolicy{{SourcePPL: tc.source}}}
		opts.Routes = []config.Policy{route}
		a, err := New(t.Context(), config.New(opts))
		require.NoError(t, err)
		req := &evaluator.Request{
			Policy: &route, Session: evaluator.RequestSession{ID: tc.sessionID},
			HTTP: evaluator.RequestHTTP{Method: http.MethodGet, Host: "app.example.com", Hostname: "app.example.com", Path: "/", IP: "10.1.2.3"},
		}
		res, err := a.state.Load().evaluator.Evaluate(ctx, req)
		require.NoError(t, err)
		response, err := a.handleResult(ctx, &envoy_service_auth_v3.CheckRequest{Attributes: &envoy_service_auth_v3.AttributeContext{
			Request: &envoy_service_auth_v3.AttributeContext_Request{Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
				Method: http.MethodGet, Scheme: "https", Host: "app.example.com", Path: "/", Headers: map[string]string{"accept": "text/html"},
			}},
		}}, req, res)
		require.NoError(t, err)
		assert.EqualValues(t, tc.status, response.GetDeniedResponse().GetStatus().GetCode(), tc.source)
	}
}
