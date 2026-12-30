package authenticate

import (
	"errors"
	"net/http"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/oidcbridge"
	"github.com/pomerium/pomerium/pkg/endpoints"
)

func (a *Authenticate) mountOIDCBridgeHandlers(mux *http.ServeMux, wrap func(http.Handler) http.Handler) {
	mux.Handle("POST "+endpoints.PathOIDCToken, wrap(a.wrapOIDCBridgeHandler((*oidcbridge.Handlers).HandleToken)))
	userInfoHandler := wrap(a.wrapOIDCBridgeHandler((*oidcbridge.Handlers).HandleUserInfo))
	mux.Handle("GET "+endpoints.PathOIDCUserInfo, userInfoHandler)
	mux.Handle("POST "+endpoints.PathOIDCUserInfo, userInfoHandler)
	mux.Handle("GET "+endpoints.PathOIDCJWKS, wrap(a.wrapOIDCBridgeHandler((*oidcbridge.Handlers).HandleJWKS)))
	mux.Handle("GET "+endpoints.PathWellKnownOpenIDConfiguration, wrap(a.wrapOIDCBridgeHandler((*oidcbridge.Handlers).HandleOIDCConfiguration)))

	// The OIDC Authorization Endpoint is user-facing and requires a valid Pomerium session.
	mux.Handle("GET "+endpoints.PathOIDCAuth, wrap(a.VerifySession(a.wrapOIDCBridgeHandler((*oidcbridge.Handlers).HandleAuth))))
}

type oidcBridgeHandlersFunc func(*oidcbridge.Handlers, http.ResponseWriter, *http.Request)

var errOIDCBridgeNotEnabled = errors.New("OIDC bridge is not enabled")

func (a *Authenticate) wrapOIDCBridgeHandler(f oidcBridgeHandlersFunc) httputil.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		handlers := a.state.Load().oidcBridgeHandlers
		if handlers == nil {
			return httputil.NewError(http.StatusNotFound, errOIDCBridgeNotEnabled)
		}

		f(handlers, w, r)
		return nil
	}
}
