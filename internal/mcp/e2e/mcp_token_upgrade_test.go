package e2e

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/oauth2"

	"github.com/pomerium/pomerium/config"
	mcphandler "github.com/pomerium/pomerium/internal/mcp"
	"github.com/pomerium/pomerium/internal/opaquetoken"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

func TestMCPTokensIssuedBeforeHostBinding(t *testing.T) {
	env := testenv.New(t)
	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		enableMCP(cfg, true)
	}))
	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "user@example.com"}}))

	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "test-server", Version: "1.0.0"}, nil)
	mcp.AddTool(mcpServer, &mcp.Tool{Name: "hello"}, func(context.Context, *mcp.CallToolRequest, any) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "hello"}}}, nil, nil
	})
	serverUpstream := upstreams.HTTP(nil, upstreams.WithDisplayName("MCP Server"))
	serverUpstream.Handle("/", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, nil).ServeHTTP)
	route := serverUpstream.Route().From(env.SubdomainURL("mcp-upgrade")).Policy(func(p *config.Policy) {
		p.AllowedDomains = []string{"example.com"}
		p.MCP = &config.MCP{Server: &config.MCPServer{}}
	})
	env.AddUpstream(serverUpstream)

	env.Start()
	snippets.WaitStartupComplete(env)

	ctx := env.Context()
	serverURL := route.URL().Value()
	u, err := url.Parse(serverURL)
	require.NoError(t, err)
	host := u.Host

	const redirectURI = "http://localhost:8080/callback"
	httpClient := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
	httpClient.Jar = nil
	clientID, _ := newDCRRegistrar(ctx, &mcphandler.AuthorizationServerMetadata{
		RegistrationEndpoint: serverURL + mcphandler.DefaultPrefix + "/register",
	}, func() *http.Client { return httpClient }, redirectURI)(t, "none")
	tokenConfig := &oauth2.Config{
		ClientID: clientID,
		Endpoint: oauth2.Endpoint{
			TokenURL:  serverURL + mcphandler.DefaultPrefix + "/token",
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}

	authorizationCode := func(t *testing.T, ctx context.Context, authorizationURL string) (*auth.AuthorizationResult, error) {
		t.Helper()
		c := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})
		c.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
			if strings.HasPrefix(req.URL.String(), redirectURI) {
				return http.ErrUseLastResponse
			}
			return nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, authorizationURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := upstreams.AuthenticateFlow(ctx, c, req, "user@example.com", false)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		// Only the first authorization of the client asks for consent.
		if resp.StatusCode == http.StatusOK {
			resp = submitConsent(t, c, resp, true)
		}
		callback, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			return nil, err
		}
		q := callback.Query()
		if q.Get("code") == "" {
			return nil, fmt.Errorf("no code in redirect to %s", callback)
		}
		return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
	}

	callTool := func(t *testing.T, initial *oauth2.Token) (token *oauth2.Token, authorizations int) {
		t.Helper()
		var initialTokenSource oauth2.TokenSource
		if initial != nil {
			initialTokenSource = tokenConfig.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, httpClient), initial)
		}
		handler, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
			PreregisteredClient: &oauthex.ClientCredentials{ClientID: clientID},
			RedirectURL:         redirectURI,
			AuthorizationCodeFetcher: func(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
				authorizations++
				return authorizationCode(t, ctx, args.URL)
			},
			Client:             httpClient,
			InitialTokenSource: initialTokenSource,
		})
		require.NoError(t, err)

		session, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil).
			Connect(ctx, &mcp.StreamableClientTransport{Endpoint: serverURL, HTTPClient: httpClient, OAuthHandler: handler},
				// a newer version retries a failed refresh, which hides the failure
				&mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
		require.NoError(t, err)
		defer session.Close()
		_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "hello"})
		require.NoError(t, err)

		ts, err := handler.TokenSource(ctx)
		require.NoError(t, err)
		token, err = ts.Token()
		require.NoError(t, err)
		return token, authorizations
	}

	for name, expiry := range map[string]time.Time{
		"access token unexpired": time.Now().Add(time.Hour),
		"access token expired":   time.Now().Add(-time.Minute),
	} {
		t.Run(name, func(t *testing.T) {
			token, authorizations := callTool(t, nil)
			require.Equal(t, 1, authorizations)

			postUpgrade := *token
			postUpgrade.Expiry = expiry
			token, authorizations = callTool(t, &postUpgrade)
			require.Equal(t, 0, authorizations)

			preUpgrade := issuedBeforeHostBinding(t, env, host, clientID, token)
			preUpgrade.Expiry = expiry
			_, authorizations = callTool(t, preUpgrade)
			assert.Equal(t, 1, authorizations)
		})
	}
}

// issuedBeforeHostBinding also clears the host of token's stored refresh record.
func issuedBeforeHostBinding(t *testing.T, env testenv.Environment, host, clientID string, token *oauth2.Token) *oauth2.Token {
	t.Helper()
	key := make([]byte, cryptutil.DefaultKeySize)
	_, err := io.ReadFull(hkdf.New(sha256.New, env.SharedSecret(), nil, []byte("model-context-protocol")), key)
	require.NoError(t, err)
	c, err := cryptutil.NewAEADCipher(key)
	require.NoError(t, err)
	now := time.Now()

	access, err := opaquetoken.Open(opaquetoken.TypeAccess, strings.TrimPrefix(token.AccessToken, "pom_mat_"), c, host, now)
	require.NoError(t, err)
	unbound, err := opaquetoken.Seal(opaquetoken.TypeAccess, access.GetId(), access.GetExpiresAt().AsTime(), "", c, access.GetRecordVersion())
	require.NoError(t, err)

	refresh, err := opaquetoken.Open(opaquetoken.TypeRefresh, strings.TrimPrefix(token.RefreshToken, "pom_mrt_"), c, clientID, now)
	require.NoError(t, err)
	storage := mcphandler.NewStorage(databroker.NewStaticClientGetter(env.NewDataBrokerServiceClient()))
	record, err := storage.GetMCPRefreshToken(env.Context(), refresh.GetId())
	require.NoError(t, err)
	record.Host = ""
	require.NoError(t, storage.PutMCPRefreshToken(env.Context(), record))

	preUpgrade := *token
	preUpgrade.AccessToken = "pom_mat_" + unbound
	return &preUpgrade
}
