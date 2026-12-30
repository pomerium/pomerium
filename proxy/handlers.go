package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"

	"go.opentelemetry.io/otel"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/handlers"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/middleware"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

// registerDashboardHandlers registers the proxy service's dashboard and API handlers on mux.
func (p *Proxy) registerDashboardHandlers(mux *http.ServeMux, opts *config.Options) {
	csp := middleware.SetHeaders(httputil.HeadersContentSecurityPolicy)
	prefix := endpoints.PathPomeriumDashboard

	// Redirect /.pomerium to /.pomerium/ while preserving query parameters.
	mux.Handle("GET "+prefix, csp(httputil.RedirectWithQuery(prefix+"/", http.StatusMovedPermanently)))

	if opts.IsRuntimeFlagSet(config.RuntimeFlagMCP) {
		// model context protocol
		mcpHandler := csp(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			srv := p.mcp.Load()
			if srv == nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			srv.HandlerFunc().ServeHTTP(w, r)
		}))
		mux.Handle(prefix+"/"+endpoints.SubPathMCP, mcpHandler)
		mux.Handle(prefix+"/"+endpoints.SubPathMCP+"/", mcpHandler)
	}

	// special pomerium endpoints for users to view their session
	mux.Handle("GET "+prefix+"/{$}", csp(httputil.HandlerFunc(p.userInfo)))
	mux.Handle(prefix+"/"+endpoints.SubPathDeviceEnrolled, csp(httputil.HandlerFunc(p.deviceEnrolled)))
	if opts.IsRuntimeFlagSet(config.RuntimeFlagPomeriumJWTEndpoint) {
		mux.Handle("GET "+prefix+"/"+endpoints.SubPathJWT, csp(httputil.HandlerFunc(p.jwtAssertion)))
	}
	if opts.IsRuntimeFlagSet(config.RuntimeFlagRoutesPortal) {
		mux.Handle("GET "+prefix+"/"+endpoints.SubPathRoutes, csp(httputil.HandlerFunc(p.routesPortalHTML)))
	}
	signOutHandler := csp(httputil.HandlerFunc(p.SignOut))
	mux.Handle("GET "+prefix+"/"+endpoints.SubPathSignOut, signOutHandler)
	mux.Handle("POST "+prefix+"/"+endpoints.SubPathSignOut, signOutHandler)
	mux.Handle("GET "+prefix+"/"+endpoints.SubPathUser, csp(httputil.HandlerFunc(p.jsonUserInfo)))
	mux.Handle(prefix+"/"+endpoints.SubPathWebAuthn, csp(p.webauthn))
	mux.Handle("GET "+prefix+"/"+endpoints.SubPathSessionBindingInfo, csp(httputil.HandlerFunc(p.sessionBindingInfo)))

	// called following authenticate auth flow to grab a new or existing session
	// the route specific cookie is returned in a signed query params
	mux.Handle("GET "+endpoints.PathPomeriumCallback, httputil.RedirectWithQuery(endpoints.PathPomeriumCallback+"/", http.StatusMovedPermanently))
	mux.Handle("GET "+endpoints.PathPomeriumCallback+"/{$}", httputil.HandlerFunc(p.Callback))

	// Programmatic API handlers
	mux.Handle("GET "+endpoints.PathPomeriumAPILogin, httputil.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		if !r.URL.Query().Has(urlutil.QueryRedirectURI) {
			http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
			return nil
		}
		return p.ProgrammaticLogin(w, r)
	}))
	if opts.IsRuntimeFlagSet(config.RuntimeFlagRoutesPortal) {
		mux.Handle("GET "+endpoints.PathPomeriumAPIRoutes, httputil.HandlerFunc(p.routesPortalJSON))
	}
}

func (p *Proxy) userInfo(w http.ResponseWriter, r *http.Request) error {
	data := p.getUserInfoData(r)
	handlers.UserInfo(data).ServeHTTP(w, r)
	return nil
}

func (p *Proxy) deviceEnrolled(w http.ResponseWriter, r *http.Request) error {
	data := p.getUserInfoData(r)
	handlers.DeviceEnrolled(data).ServeHTTP(w, r)
	return nil
}

// Callback handles the result of a successful call to the authenticate service
// and is responsible setting per-route sessions.
func (p *Proxy) Callback(w http.ResponseWriter, r *http.Request) error {
	return p.state.Load().authenticateFlow.Callback(w, r)
}

// ProgrammaticLogin returns a signed url that can be used to login
// using the authenticate service.
func (p *Proxy) ProgrammaticLogin(w http.ResponseWriter, r *http.Request) error {
	state := p.state.Load()
	options := p.currentConfig.Load().Options

	redirectURI, err := urlutil.ParseAndValidateURL(r.FormValue(urlutil.QueryRedirectURI))
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, err)
	}

	if !urlutil.IsRedirectAllowed(redirectURI, state.programmaticRedirectDomainWhitelist) {
		return httputil.NewError(http.StatusBadRequest, errors.New("invalid redirect uri"))
	}

	idp, err := options.GetIdentityProviderForRequestURL(urlutil.GetAbsoluteURL(r).String())
	if err != nil {
		return httputil.NewError(http.StatusInternalServerError, err)
	}

	callbackURI := urlutil.GetAbsoluteURL(r)
	callbackURI.Path = endpoints.PathPomeriumCallback + "/"
	q := url.Values{}
	q.Set(urlutil.QueryCallbackURI, callbackURI.String())
	q.Set(urlutil.QueryIsProgrammatic, "true")

	rawURL, err := state.authenticateFlow.AuthenticateSignInURL(
		r.Context(), q, redirectURI, idp.GetId(), nil)
	if err != nil {
		return httputil.NewError(http.StatusInternalServerError, err)
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, rawURL)
	return nil
}

// jwtAssertion returns the current request's JWT assertion (rfc7519#section-10.3.1).
func (p *Proxy) jwtAssertion(w http.ResponseWriter, r *http.Request) error {
	rawAssertionJWT := r.Header.Get(httputil.HeaderPomeriumJWTAssertion)
	if info := userInfoFromJWT(rawAssertionJWT); info == nil {
		return httputil.NewError(http.StatusNotFound, errors.New("jwt not found"))
	}

	w.Header().Set("Content-Type", "application/jwt")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, rawAssertionJWT)
	return nil
}

// jsonUserInfo serves the same user info as in the Pomerium JWT, but as a plain JSON object.
// Note that this is a subset of the full IdP user info from the main HTML user info page.
func (p *Proxy) jsonUserInfo(w http.ResponseWriter, r *http.Request) error {
	userInfo := userInfoFromJWT(r.Header.Get(httputil.HeaderPomeriumJWTAssertion))
	if userInfo == nil {
		return httputil.NewError(http.StatusNotFound, errors.New("not found"))
	}

	b, err := json.Marshal(userInfo)
	if err != nil {
		return httputil.NewError(http.StatusNotFound, errors.New("not found"))
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
	return nil
}

func (p *Proxy) sessionBindingInfo(w http.ResponseWriter, r *http.Request) error {
	return p.redirectToAuthenticate(w, r, authenticateDashboardRedirect{
		subPath: endpoints.SubPathSessionBindingInfo,
	})
}

type authenticateDashboardRedirect struct {
	subPath string
	query   url.Values
	sign    bool
}

// redirectToAuthenticate sends the user to the equivalent endpoint on the authenticate service
func (p *Proxy) redirectToAuthenticate(
	w http.ResponseWriter, r *http.Request, opt authenticateDashboardRedirect,
) error {
	state := p.state.Load()

	dashboardURL := state.authenticateDashboardURL.ResolveReference(&url.URL{Path: opt.subPath})
	q := dashboardURL.Query()
	maps.Copy(q, opt.query)
	otel.GetTextMapPropagator().Inject(r.Context(), trace.PomeriumURLQueryCarrier(q))
	dashboardURL.RawQuery = q.Encode()

	redirectTo := dashboardURL.String()
	if opt.sign {
		redirectTo = urlutil.NewSignedURL(state.sharedKey, dashboardURL).String()
	}

	httputil.Redirect(w, r, redirectTo, http.StatusFound)
	return nil
}

// userInfoFromJWT extracts user info claims from the Pomerium JWT. Returns nil
// if the JWT could not be parsed or if it does not contain a subject.
func userInfoFromJWT(rawJWT string) map[string]any {
	var payload map[string]any
	if cryptutil.UnverifiedClaims(rawJWT, cryptutil.SigningKeyAlgorithms, &payload) != nil {
		return nil
	} else if sub, ok := payload["sub"].(string); !ok || sub == "" {
		return nil
	}

	// Remove claims pertaining to the JWT itself (not the user info).
	for _, claim := range []string{"iss", "aud", "exp", "iat", "jti"} {
		delete(payload, claim)
	}

	return payload
}
