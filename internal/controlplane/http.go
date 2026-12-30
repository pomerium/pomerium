// Package controlplane contains the HTTP and gRPC base servers and the xDS gRPC implementation for envoy.
package controlplane

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/CAFxX/httpcompression"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/handlers"
	internal_httputil "github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/mcp"
	"github.com/pomerium/pomerium/internal/middleware"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/pkg/endpoints"
	hpke_handlers "github.com/pomerium/pomerium/pkg/hpke/handlers"
	"github.com/pomerium/pomerium/pkg/telemetry/requestid"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

func (srv *Server) wrapHTTPMiddleware(ctx context.Context, h http.Handler) http.Handler {
	logger := log.Ctx(ctx)
	compressor, err := httpcompression.DefaultAdapter()
	if err != nil {
		panic(err)
	}

	return internal_httputil.Chain(
		h,
		compressor,
		requestid.HTTPMiddleware(),
		log.NewHandler(func() *zerolog.Logger { return logger }),
		log.AccessHandler(func(r *http.Request, status, size int, duration time.Duration) {
			log.FromRequest(r).Debug().
				Dur("duration", duration).
				Int("size", size).
				Int("status", status).
				Str("method", r.Method).
				Str("host", r.Host).
				Str("path", r.URL.String()).
				Msg("http-request")
		}),
		middleware.Recovery,
		log.RemoteAddrHandler("ip"),
		log.UserAgentHandler("user_agent"),
		log.RefererHandler("referer"),
		log.RequestIDHandler("request-id"),
		telemetry.HTTPStatsHandler(func() string {
			return srv.currentConfig.Load().Options.InstallationID
		}, srv.name),
	)
}

func (srv *Server) mountCommonEndpoints(root *http.ServeMux, cfg *config.Config) error {
	authenticateURL, err := cfg.Options.GetAuthenticateURL()
	if err != nil {
		return fmt.Errorf("invalid authenticate URL: %w", err)
	}

	signingKey, err := cfg.Options.GetSigningKey()
	if err != nil {
		return fmt.Errorf("invalid signing key: %w", err)
	}

	hpkePrivateKey, err := cfg.Options.GetHPKEPrivateKey()
	if err != nil {
		return fmt.Errorf("invalid hpke private key: %w", err)
	}
	hpkePublicKey := hpkePrivateKey.PublicKey()

	root.HandleFunc(endpoints.PathHealthz, handlers.HealthCheck)
	root.HandleFunc(endpoints.PathPing, handlers.HealthCheck)

	traceHandler := trace.NewHTTPMiddleware(otelhttp.WithTracerProvider(srv.tracerProvider))
	wellKnown := traceHandler(handlers.WellKnownPomerium(authenticateURL))
	root.Handle(endpoints.PathWellKnownPomerium, wellKnown)
	root.Handle(endpoints.PathWellKnownPomerium+"/{$}", wellKnown)
	root.Handle("GET "+endpoints.PathJWKS, traceHandler(handlers.JWKSHandler(signingKey)))
	root.Handle("GET "+endpoints.PathHPKEPublicKey, traceHandler(hpke_handlers.HPKEPublicKeyHandler(hpkePublicKey)))
	dcrEnabled := cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagMCPDynamicClientRegistration)
	if cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP) {
		asMeta := mcp.AuthorizationServerMetadataHandler(mcp.DefaultPrefix, dcrEnabled)
		root.Handle("GET "+mcp.WellKnownAuthorizationServerEndpoint, asMeta)
		root.Handle("OPTIONS "+mcp.WellKnownAuthorizationServerEndpoint, asMeta)

		prMeta := mcp.ProtectedResourceMetadataHandler(mcp.DefaultPrefix, dcrEnabled)
		root.Handle("GET "+mcp.WellKnownProtectedResourceEndpoint, prMeta)
		root.Handle("OPTIONS "+mcp.WellKnownProtectedResourceEndpoint, prMeta)
		root.Handle("GET "+mcp.WellKnownProtectedResourceEndpoint+"/", prMeta)
		root.Handle("OPTIONS "+mcp.WellKnownProtectedResourceEndpoint+"/", prMeta)
	}

	return nil
}
