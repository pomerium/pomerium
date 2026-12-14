package authorize

import (
	"context"
	"crypto/subtle"

	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
)

type extAuthzTokenGate struct{ authorize *Authorize }

func (gate extAuthzTokenGate) Check(ctx context.Context, req *envoy_service_auth_v3.CheckRequest) (*envoy_service_auth_v3.CheckResponse, error) {
	got := metadata.ValueFromIncomingContext(ctx, envoyconfig.ExtAuthzTokenMetadataKey)
	want := gate.authorize.extAuthzToken.Load()
	if want == nil || len(got) != 1 || subtle.ConstantTimeCompare([]byte(got[0]), *want) != 1 {
		return nil, status.Error(codes.Unauthenticated, "invalid ext_authz token")
	}
	return gate.authorize.Check(ctx, req)
}

func (a *Authorize) updateExtAuthzToken(cfg *config.Config) {
	sharedKey, err := cfg.Options.GetSharedKey()
	if err != nil {
		return
	}
	token, err := envoyconfig.ExtAuthzToken(sharedKey)
	if err != nil {
		return
	}
	b := []byte(token)
	a.extAuthzToken.Store(&b)
}
