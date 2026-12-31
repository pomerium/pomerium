package authorize

import (
	"context"
	"net/http"
	"testing"
	"time"

	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/authorize/evaluator"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/internal/sessions"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/storage"
)

type errorQuerier struct {
	storage.Querier
	err error
}

func (q errorQuerier) Query(context.Context, *databroker.QueryRequest, ...grpc.CallOption) (*databroker.QueryResponse, error) {
	return nil, q.err
}

func newMCPSessionTestAuthorize(t *testing.T) (a *Authorize, accessToken string) {
	t.Helper()

	cfg := config.New(config.NewDefaultOptions())
	cfg.Options.RuntimeFlags[config.RuntimeFlagMCP] = true
	a, err := New(t.Context(), cfg)
	require.NoError(t, err)

	// the access token itself is always unexpired
	accessToken, err = a.state.Load().mcp.GetHostBoundAccessToken("s1", 1, time.Now().Add(time.Hour), "mcp.example.com")
	require.NoError(t, err)
	return a, accessToken
}

func TestGetMCPSession_ValidatesSession(t *testing.T) {
	t.Parallel()

	a, accessToken := newMCPSessionTestAuthorize(t)
	past := timestamppb.New(time.Now().Add(-time.Minute))
	future := timestamppb.New(time.Now().Add(time.Hour))

	for _, tc := range []struct {
		name    string
		session *session.Session
		expired bool
	}{
		{"valid", &session.Session{ExpiresAt: future}, false},
		{"expired session", &session.Session{ExpiresAt: past}, true},
		{"expired oauth token without refresh token", &session.Session{
			ExpiresAt:  future,
			OauthToken: &session.OAuthToken{ExpiresAt: past},
		}, true},
		{"expired oauth token with refresh disabled", &session.Session{
			ExpiresAt:       future,
			RefreshDisabled: true,
			OauthToken:      &session.OAuthToken{ExpiresAt: past, RefreshToken: "refresh"},
		}, true},
		{"expired oauth token that can be refreshed", &session.Session{
			ExpiresAt:  future,
			OauthToken: &session.OAuthToken{ExpiresAt: past, RefreshToken: "refresh"},
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.session.Id = "s1"
			ctx := storage.WithQuerier(t.Context(), storage.NewStaticQuerier(tc.session))
			hreq := bearerReq(accessToken)
			req := &evaluator.Request{Policy: &config.Policy{
				MCP: &config.MCP{Server: &config.MCPServer{}},
			}}

			s, err := a.getMCPSession(ctx, hreq)
			loaded, loadErr := a.loadSession(ctx, hreq, req)
			// an expired session is unauthenticated, not a failed check
			require.NoError(t, loadErr)
			if tc.expired {
				assert.Nil(t, s)
				assert.ErrorIs(t, err, session.ErrSessionExpired)
				assert.ErrorIs(t, err, sessions.ErrNoSessionFound)
				assert.Nil(t, loaded)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "s1", s.GetId())
			require.NotNil(t, loaded)
			assert.Equal(t, "s1", loaded.GetId())
		})
	}
}

func TestGetMCPSession_PropagatesDataBrokerErrors(t *testing.T) {
	t.Parallel()

	a, accessToken := newMCPSessionTestAuthorize(t)
	hreq := bearerReq(accessToken)
	req := &evaluator.Request{Policy: &config.Policy{
		MCP: &config.MCP{Server: &config.MCPServer{}},
	}}

	ctx := storage.WithQuerier(t.Context(), errorQuerier{err: status.Error(codes.Unavailable, "unavailable")})
	_, err := a.getMCPSession(ctx, hreq)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.NotErrorIs(t, err, sessions.ErrNoSessionFound)

	_, err = a.loadSession(ctx, hreq, req)
	assert.Equal(t, codes.Unavailable, status.Code(err))

	ctx = storage.WithQuerier(t.Context(), errorQuerier{err: status.Error(codes.NotFound, "not found")})
	_, err = a.getMCPSession(ctx, hreq)
	assert.ErrorIs(t, err, sessions.ErrNoSessionFound)
}

// Without the session the application would see a signed-in user as anonymous, so
// a session that cannot be read is an error even if the policy allows everyone.
// Envoy answers an error, or no answer before its deadline, with a 503.
func TestCheckWithoutDataBroker(t *testing.T) {
	t.Parallel()

	policy := config.Policy{
		From: "https://mcp.example.com", To: mustParseWeightedURLs(t, "https://upstream.example.com"),
		MCP:                              &config.MCP{Server: &config.MCPServer{}},
		AllowPublicUnauthenticatedAccess: true,
	}
	routeID, err := policy.RouteID()
	require.NoError(t, err)
	opts := config.NewDefaultOptions()
	opts.RuntimeFlags[config.RuntimeFlagMCP] = true
	opts.DataBroker.ServiceURL = "http://127.0.0.1:1"
	opts.Policies = []config.Policy{policy}
	a, err := New(t.Context(), config.New(opts))
	require.NoError(t, err)
	accessToken, err := a.state.Load().mcp.GetHostBoundAccessToken("s1", 1, time.Now().Add(time.Hour), "mcp.example.com")
	require.NoError(t, err)

	check := func(headers map[string]string) (*envoy_service_auth_v3.CheckResponse, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		return a.Check(ctx, &envoy_service_auth_v3.CheckRequest{Attributes: &envoy_service_auth_v3.AttributeContext{
			ContextExtensions: envoyconfig.MakeExtAuthzContextExtensions(false, routeID, 0),
			Request: &envoy_service_auth_v3.AttributeContext_Request{Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
				Method: http.MethodGet, Scheme: "https", Host: "mcp.example.com", Path: "/", Headers: headers,
			}},
		}})
	}
	_, err = check(map[string]string{"authorization": "Bearer " + accessToken})
	assert.Error(t, err)

	res, err := check(nil)
	require.NoError(t, err)
	assert.NotNil(t, res.GetOkResponse(), "a request without a session does not need one")
}
