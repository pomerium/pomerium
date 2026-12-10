package authorize_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
)

func TestCheckRequiresExtAuthzToken(t *testing.T) {
	env := testenv.New(t)
	up := upstreams.HTTP(nil)
	up.Handle("/", func(w http.ResponseWriter, r *http.Request) {
		_ = r.Header.Write(w)
	})
	route := up.Route().From(env.SubdomainURL("secret")).PPL(`allow: {and: [{accept: true}]}`).Policy(func(p *config.Policy) {
		p.ID = "secret"
		p.SetRequestHeaders = map[string]string{"X-Static-Secret": "static-secret"}
	})
	env.AddUpstream(up)
	env.Start()
	snippets.WaitStartupComplete(env)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	resp, err := up.Get(route, upstreams.Context(ctx))
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	token, err := envoyconfig.ExtAuthzToken(env.SharedSecret())
	require.NoError(t, err)
	upstreamHeaders := strings.ToLower(string(body))
	require.Contains(t, upstreamHeaders, "x-static-secret: static-secret")
	assert.NotContains(t, upstreamHeaders, envoyconfig.ExtAuthzTokenMetadataKey)
	assert.NotContains(t, upstreamHeaders, strings.ToLower(token))

	cc, err := grpc.NewClient(fmt.Sprintf("%s:%d", env.Host(), env.Ports().ProxyGRPC.Value()), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cc.Close() })
	client := envoy_service_auth_v3.NewAuthorizationClient(cc)

	const tokenKey = envoyconfig.ExtAuthzTokenMetadataKey
	for name, tc := range map[string]struct {
		md   metadata.MD
		code codes.Code
	}{
		"no-token":               {nil, codes.Unauthenticated},
		"wrong-token":            {metadata.Pairs(tokenKey, "wrong"), codes.Unauthenticated},
		"shared-secret-as-token": {metadata.Pairs(tokenKey, base64.StdEncoding.EncodeToString(env.SharedSecret())), codes.Unauthenticated},
		"repeated-token":         {metadata.Pairs(tokenKey, token, tokenKey, token), codes.Unauthenticated},
		"token":                  {metadata.Pairs(tokenKey, token), codes.OK},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := client.Check(metadata.NewOutgoingContext(t.Context(), tc.md), &envoy_service_auth_v3.CheckRequest{
				Attributes: &envoy_service_auth_v3.AttributeContext{
					ContextExtensions: envoyconfig.MakeExtAuthzContextExtensions(true, "secret", 0),
					Request: &envoy_service_auth_v3.AttributeContext_Request{Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
						Method: http.MethodGet, Scheme: "https", Host: "secret.example.com", Path: "/",
					}},
				},
			})
			assert.Equal(t, tc.code, status.Code(err), "upstream headers returned: %v", res.GetOkResponse().GetHeaders())
		})
	}
}
