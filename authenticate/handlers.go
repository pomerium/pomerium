package authenticate

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/rs/cors"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	oteltrace "go.opentelemetry.io/otel/trace"

	"github.com/pomerium/pomerium/internal/authenticateflow"
	"github.com/pomerium/pomerium/internal/handlers"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/middleware"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

var userCodePattern = regexp.MustCompile(`^[a-zA-Z0-9-_]+$`)

// Handler returns the authenticate service's handler chain.
func (a *Authenticate) Handler() http.Handler {
	mux := http.NewServeMux()
	a.Mount(mux)
	return mux
}

// Mount registers the authenticate routes on mux.
func (a *Authenticate) Mount(mux *http.ServeMux) {
	cop := http.NewCrossOriginProtection()
	cop.AddInsecureBypassPattern(endpoints.PathPomeriumVerifyAccessToken)
	cop.AddInsecureBypassPattern(endpoints.PathPomeriumVerifyIdentityToken)
	cop.AddInsecureBypassPattern(endpoints.PathAuthenticateCallback) // protected by separate CSRF token

	csrfMiddleware := func(h http.Handler) http.Handler {
		return httputil.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			if err := cop.Check(r); err != nil {
				return httputil.NewError(http.StatusBadRequest, err)
			}
			h.ServeHTTP(w, r)
			return nil
		})
	}
	csp := middleware.SetHeaders(httputil.HeadersContentSecurityPolicy)
	tracing := trace.NewHTTPMiddleware(otelhttp.WithTracerProvider(a.tracerProvider))
	wrap := func(h http.Handler) http.Handler {
		return httputil.Chain(h, csp, csrfMiddleware, tracing)
	}

	a.mountOIDCBridgeHandlers(mux, wrap)

	// redirect / to /.pomerium/
	mux.Handle("/{$}", wrap(http.RedirectHandler(endpoints.PathPomeriumDashboard+"/", http.StatusFound)))

	mux.Handle("GET "+endpoints.PathRobotsTxt, wrap(http.HandlerFunc(a.RobotsTxt)))

	// Identity Provider (IdP) endpoints
	oauthCallbackHandler := wrap(httputil.HandlerFunc(a.OAuthCallback))
	mux.Handle("GET "+endpoints.PathAuthenticateCallback, oauthCallbackHandler)
	mux.Handle("POST "+endpoints.PathAuthenticateCallback, oauthCallbackHandler)

	a.mountDashboard(mux, wrap)
}

func (a *Authenticate) mountDashboard(mux *http.ServeMux, wrap func(http.Handler) http.Handler) {
	c := cors.New(cors.Options{
		AllowOriginRequestFunc: func(r *http.Request, _ string) bool {
			state := a.state.Load()
			err := state.flow.VerifyAuthenticateSignature(r)
			if err == nil {
				log.FromRequest(r).Info().Msg("authenticate: signed URL, adding CORS headers")
			}
			return err == nil
		},
		AllowCredentials: true,
		AllowedHeaders:   []string{"*"},
	})
	dash := func(h http.Handler) http.Handler {
		return wrap(c.Handler(h))
	}
	dashSession := func(h http.Handler) http.Handler {
		return wrap(c.Handler(a.VerifySession(h)))
	}

	prefix := endpoints.PathPomeriumDashboard
	// Redirect /.pomerium to /.pomerium/ while preserving query parameters.
	mux.Handle(prefix, dash(httputil.RedirectWithQuery(prefix+"/", http.StatusMovedPermanently)))

	// routes that don't need a session:
	mux.Handle(prefix+"/"+endpoints.SubPathSignOut, dash(httputil.HandlerFunc(a.SignOut)))
	mux.Handle("GET "+prefix+"/"+endpoints.SubPathSignedOut, dash(httputil.HandlerFunc(a.signedOut)))
	mux.Handle("POST "+prefix+"/"+endpoints.SubPathVerifyAccessToken, dash(httputil.HandlerFunc(a.verifyAccessToken)))
	mux.Handle("POST "+prefix+"/"+endpoints.SubPathVerifyIdentityToken, dash(httputil.HandlerFunc(a.verifyIdentityToken)))

	// routes that need a session:
	mux.Handle(prefix+"/{$}", dashSession(a.requireValidSignatureOnRedirect(a.userInfo)))

	mux.Handle("GET "+prefix+"/session_binding_info", dashSession(httputil.HandlerFunc(a.sessionBindingInfo)))
	mux.Handle("POST "+prefix+"/session_binding/revoke", dashSession(httputil.HandlerFunc(a.revokeSessionBinding)))
	mux.Handle("POST "+prefix+"/identity_binding/revoke", dashSession(httputil.HandlerFunc(a.revokeIdentityBinding)))

	pendingSessionHandler := dashSession(a.requireValidSignatureOnRedirect(
		httputil.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			sessionState, err := a.getSessionHandleFromRequest(r)
			if err != nil {
				return err
			}
			return a.state.Load().flow.AuthenticatePendingSession(w, r, sessionState)
		}),
	))
	signInHandler := dashSession(httputil.HandlerFunc(a.SignIn))
	mux.HandleFunc(prefix+"/"+endpoints.SubPathSignIn, func(w http.ResponseWriter, r *http.Request) {
		hasUserCode := userCodePattern.MatchString(r.URL.Query().Get("user_code"))
		if hasUserCode &&
			(r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodPost) {
			pendingSessionHandler.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			signInHandler.ServeHTTP(w, r)
			return
		}
		if hasUserCode {
			w.Header().Set("Allow", "GET, HEAD, POST, OPTIONS")
		} else {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		}
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	})
	mux.Handle(prefix+"/"+endpoints.SubPathDeviceEnrolled, dashSession(httputil.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		handlers.DeviceEnrolled(a.getUserInfoData(r)).ServeHTTP(w, r)
		return nil
	})))
}

// VerifySession is the middleware used to enforce a valid authentication
// session handle is attached to the users's request context.
func (a *Authenticate) VerifySession(next http.Handler) http.Handler {
	return httputil.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		ctx, span := a.tracer.Start(r.Context(), "authenticate.VerifySession")
		defer span.End()
		r = r.WithContext(ctx)

		state := a.state.Load()
		idpID := a.getIdentityProviderIDForRequest(r)

		h, err := a.getSessionHandleFromRequest(r)
		if err != nil {
			log.FromRequest(r).Info().
				Err(err).
				Str("idp-id", idpID).
				Msg("authenticate: session load error")
			span.AddEvent("session load error",
				oteltrace.WithAttributes(attribute.String("error", err.Error())))
			return a.reauthenticateOrFail(w, r, err)
		}

		if h.IdentityProviderId != idpID {
			log.FromRequest(r).Info().
				Str("idp-id", idpID).
				Str("session-idp-id", h.IdentityProviderId).
				Str("id", h.Id).
				Msg("authenticate: session not associated with identity provider")
			span.AddEvent("session not associated with identity provider")
			return a.reauthenticateOrFail(w, r, err)
		}

		if err := state.flow.VerifySession(ctx, r, h); err != nil {
			log.FromRequest(r).Info().
				Err(err).
				Str("idp-id", idpID).
				Msg("authenticate: couldn't verify session")
			span.AddEvent("couldn't verify session",
				oteltrace.WithAttributes(attribute.String("error", err.Error())))
			return a.reauthenticateOrFail(w, r, err)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
		return nil
	})
}

// RobotsTxt handles the /robots.txt route.
func (a *Authenticate) RobotsTxt(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "User-agent: *\nDisallow: /")
}

// SignIn handles authenticating a user.
func (a *Authenticate) SignIn(w http.ResponseWriter, r *http.Request) error {
	ctx, span := a.tracer.Start(r.Context(), "authenticate.SignIn")
	defer span.End()
	r = r.WithContext(ctx)

	state := a.state.Load()

	h, err := a.getSessionHandleFromRequest(r)
	if err != nil {
		state.sessionHandleWriter.ClearSessionHandle(w)
		return err
	}

	return state.flow.SignIn(w, r, h)
}

func (a *Authenticate) signedOut(w http.ResponseWriter, r *http.Request) error {
	handlers.SignedOut(handlers.SignedOutData{
		BrandingOptions: a.options.Load().BrandingOptions,
	}).ServeHTTP(w, r)
	return nil
}

// reauthenticateOrFail starts the authenticate process by redirecting the
// user to their respective identity provider. This function also builds the
// 'state' parameter which is encrypted and includes authenticating data
// for validation.
// If the request is a `xhr/ajax` request (e.g the `X-Requested-With` header)
// is set do not redirect but instead return 401 unauthorized.
//
// https://openid.net/specs/openid-connect-core-1_0-final.html#AuthRequest
// https://tools.ietf.org/html/rfc6749#section-4.2.1
// https://developer.mozilla.org/en-US/docs/Web/API/XMLHttpRequest
func (a *Authenticate) reauthenticateOrFail(w http.ResponseWriter, r *http.Request, err error) error {
	// If request AJAX/XHR request, return a 401 instead because the redirect
	// will almost certainly violate their CORs policy
	if reqType := r.Header.Get("X-Requested-With"); strings.EqualFold(reqType, "XmlHttpRequest") {
		return httputil.NewError(http.StatusUnauthorized, err)
	}

	state := a.state.Load()
	options := a.options.Load()
	idpID := a.getIdentityProviderIDForRequest(r)

	authenticator, err := a.cfg.getIdentityProvider(a.backgroundCtx, a.tracerProvider, options, idpID)
	if err != nil {
		return err
	}

	state.flow.LogAuthenticateEvent(r)

	state.sessionHandleWriter.ClearSessionHandle(w)
	redirectURL := state.redirectURL.ResolveReference(r.URL)
	redirectURLValues := redirectURL.Query()
	var traceID string
	if tp := trace.PomeriumURLQueryCarrier(redirectURLValues).Get("traceparent"); len(tp) == 55 {
		if traceIDBytes, err := hex.DecodeString(tp[3:35]); err == nil {
			traceFlags, _ := hex.DecodeString(tp[53:55])
			if len(traceFlags) != 1 {
				traceFlags = []byte{0}
			}
			traceID = base64.RawURLEncoding.EncodeToString(append(traceIDBytes, traceFlags[0]))
		}
	}
	token := state.csrf.EnsureCookieSet(w, r)
	now := time.Now().Unix()
	b := fmt.Appendf(nil, "%s|%d|%s|", token, now, traceID)
	enc := cryptutil.Encrypt(state.cookieCipher, []byte(redirectURL.String()), b)
	b = append(b, enc...)
	encodedState := base64.URLEncoding.EncodeToString(b)

	if shouldUsePKCE(authenticator) {
		if state.pkceStore == nil {
			return httputil.NewError(http.StatusInternalServerError, fmt.Errorf("pkce store not configured"))
		}
		ctx, err := state.pkceStore.InitVerifier(r.Context(), w, encodedState)
		if err != nil {
			return httputil.NewError(http.StatusInternalServerError, fmt.Errorf("failed to store pkce verifier: %w", err))
		}
		r = r.WithContext(ctx)
	}

	err = authenticator.SignIn(w, r, encodedState)
	if err != nil {
		return httputil.NewError(http.StatusInternalServerError,
			fmt.Errorf("failed to sign in: %w", err))
	}
	return nil
}

// OAuthCallback handles the callback from the identity provider.
//
// https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowSteps
// https://openid.net/specs/openid-connect-core-1_0.html#AuthResponse
func (a *Authenticate) OAuthCallback(w http.ResponseWriter, r *http.Request) error {
	redirect, err := a.getOAuthCallback(w, r)
	if err != nil {
		return fmt.Errorf("authenticate.OAuthCallback: %w", err)
	}
	httputil.Redirect(w, r, redirect.String(), http.StatusFound)
	return nil
}

func (a *Authenticate) statusForErrorCode(errorCode string) int {
	switch errorCode {
	case "access_denied", "unauthorized_client":
		return http.StatusUnauthorized
	default:
		return http.StatusBadRequest
	}
}

func (a *Authenticate) getOAuthCallback(w http.ResponseWriter, r *http.Request) (*url.URL, error) {
	ctx, span := a.tracer.Start(r.Context(), "authenticate.OAuthCallback")
	defer span.End()

	state := a.state.Load()
	options := a.options.Load()

	// Error Authentication Response: rfc6749#section-4.1.2.1 & OIDC#3.1.2.6
	//
	// first, check if the identity provider returned an error
	if idpError := r.FormValue("error"); idpError != "" {
		return nil, httputil.NewError(a.statusForErrorCode(idpError), fmt.Errorf("identity provider: %v", idpError))
	}

	// fail if no session redemption code is returned
	code := r.FormValue("code")
	if code == "" {
		return nil, httputil.NewError(http.StatusBadRequest, fmt.Errorf("identity provider returned empty code"))
	}

	// state includes a csrf token and redirect uri
	encodedState := r.FormValue("state")
	bytes, err := base64.URLEncoding.DecodeString(encodedState)
	if err != nil {
		return nil, httputil.NewError(http.StatusBadRequest, fmt.Errorf("bad bytes: %w", err))
	}

	// split state into concat'd components
	// (token|timestamp|trace_id+flags|encrypted_data(redirect_url)+mac(token|timestamp|trace_id+flags|))
	statePayload := strings.SplitN(string(bytes), "|", 4)
	if len(statePayload) != 4 {
		return nil, httputil.NewError(http.StatusBadRequest, fmt.Errorf("state malformed, size: %d", len(statePayload)))
	}

	// Use our AEAD construct to enforce secrecy and authenticity:
	// mac: to validate the token/timestamp/trace_id+flags
	// decrypt: to prevent leaking 'redirect_uri' to IdP or logs
	b := fmt.Append(nil, statePayload[0], "|", statePayload[1], "|", statePayload[2], "|")
	redirectString, err := cryptutil.Decrypt(state.cookieCipher, []byte(statePayload[3]), b)
	if err != nil {
		return nil, httputil.NewError(http.StatusBadRequest, err)
	}
	redirectURL, err := urlutil.ParseAndValidateURL(string(redirectString))
	if err != nil {
		return nil, httputil.NewError(http.StatusBadRequest, err)
	}

	// Validate the token against the value stored in the CSRF cookie.
	if state.csrf.ValidateToken(r, statePayload[0]) != nil {
		return nil, httputil.NewError(http.StatusBadRequest, fmt.Errorf("invalid CSRF token"))
	}

	// verify that the returned timestamp is valid
	if err := cryptutil.ValidTimestamp(statePayload[1]); err != nil {
		return nil, httputil.NewError(http.StatusBadRequest, err).WithDescription(fmt.Sprintf(`
The request expired. This may be because a login attempt took too long, or because the server's clock is out of sync.

Try again by following this link: [%s](%s).

Or contact your administrator.
`, redirectURL.String(), redirectURL.String()))
	}

	idpID := state.flow.GetIdentityProviderIDForURLValues(redirectURL.Query())

	authenticator, err := a.cfg.getIdentityProvider(a.backgroundCtx, a.tracerProvider, options, idpID)
	if err != nil {
		return nil, err
	}

	usePKCE := shouldUsePKCE(authenticator)
	if usePKCE {
		if state.pkceStore == nil {
			return nil, httputil.NewError(http.StatusInternalServerError, fmt.Errorf("pkce store not configured"))
		}
		pkceCtx, err := state.pkceStore.PopVerifier(ctx, w, r, encodedState)
		if err != nil {
			return nil, httputil.NewError(http.StatusBadRequest, err)
		}
		ctx = pkceCtx
	}

	// Successful Authentication Response: rfc6749#section-4.1.2 & OIDC#3.1.2.5
	//
	// Exchange the supplied Authorization Code for a valid user session.
	var claims identity.SessionClaims
	accessToken, err := authenticator.Authenticate(ctx, code, &claims)
	if err != nil {
		return nil, fmt.Errorf("error redeeming authenticate code: %w", err)
	}

	h := session.NewHandle(idpID)
	err = claims.Claims.Claims(h)
	if err != nil {
		return nil, fmt.Errorf("error unmarshaling session handle: %w", err)
	}

	h = h.WithNewIssuer(state.redirectURL.Hostname(), []string{state.redirectURL.Hostname()})
	if nextRedirectURL, err := urlutil.ParseAndValidateURL(redirectURL.Query().Get(urlutil.QueryRedirectURI)); err == nil {
		h.Aud = append(h.Aud, nextRedirectURL.Hostname())
	}

	// save the session and access token to the databroker/cookie store
	if err := state.flow.PersistSession(ctx, w, h, claims, accessToken); err != nil {
		return nil, fmt.Errorf("failed saving new session: %w", err)
	}

	// ...  and the user state to local storage.
	if err := state.sessionHandleWriter.WriteSessionHandle(w, h); err != nil {
		return nil, fmt.Errorf("failed saving new session: %w", err)
	}

	return redirectURL, nil
}

func (a *Authenticate) getSessionHandleFromRequest(r *http.Request) (*session.Handle, error) {
	state := a.state.Load()
	return state.sessionHandleReader.ReadSessionHandle(r)
}

func (a *Authenticate) userInfo(w http.ResponseWriter, r *http.Request) error {
	ctx, span := a.tracer.Start(r.Context(), "authenticate.userInfo")
	defer span.End()

	options := a.options.Load()

	r = r.WithContext(ctx)
	r = authenticateflow.GetExternalAuthenticateRequest(r, options)

	// if we came in with a redirect URI, save it to a cookie so it doesn't expire with the HMAC
	if redirectURI := r.FormValue(urlutil.QueryRedirectURI); redirectURI != "" {
		u := urlutil.GetAbsoluteURL(r)
		u.RawQuery = ""

		cookie := options.NewCookie()
		cookie.Name = urlutil.QueryRedirectURI
		cookie.Value = redirectURI

		http.SetCookie(w, cookie)
		http.Redirect(w, r, u.String(), http.StatusFound)
		return nil
	}

	handlers.UserInfo(a.getUserInfoData(r)).ServeHTTP(w, r)
	return nil
}

func (a *Authenticate) sessionBindingInfo(w http.ResponseWriter, r *http.Request) error {
	ctx, span := a.tracer.Start(r.Context(), "authenticate.sessionBindingInfo")
	defer span.End()
	r = r.WithContext(ctx)
	state := a.state.Load()
	h, err := a.getSessionHandleFromRequest(r)
	if err != nil {
		h = session.NewHandle("")
	}
	if err := state.flow.GetSessionBindingInfo(w, r, h); err != nil {
		return err
	}
	return nil
}

func (a *Authenticate) revokeSessionBinding(w http.ResponseWriter, r *http.Request) error {
	ctx, span := a.tracer.Start(r.Context(), "authenticate.revokeSessionBinding")
	defer span.End()
	r = r.WithContext(ctx)
	state := a.state.Load()
	h, err := a.getSessionHandleFromRequest(r)
	if err != nil {
		h = session.NewHandle("")
	}
	if err := state.flow.RevokeSessionBinding(w, r, h); err != nil {
		return err
	}
	return nil
}

func (a *Authenticate) revokeIdentityBinding(w http.ResponseWriter, r *http.Request) error {
	ctx, span := a.tracer.Start(r.Context(), "authenticate.revokeIdentityBinding")
	defer span.End()
	r = r.WithContext(ctx)
	state := a.state.Load()
	h, err := a.getSessionHandleFromRequest(r)
	if err != nil {
		h = session.NewHandle("")
	}
	if err := state.flow.RevokeIdentityBinding(w, r, h); err != nil {
		return err
	}
	return nil
}

func (a *Authenticate) getUserInfoData(r *http.Request) handlers.UserInfoData {
	state := a.state.Load()

	h, err := a.getSessionHandleFromRequest(r)
	if err != nil {
		h = session.NewHandle("")
	}

	data := state.flow.GetUserInfoData(r, h)
	data.BrandingOptions = a.options.Load().BrandingOptions
	return data
}

func (a *Authenticate) getIdentityProviderIDForRequest(r *http.Request) string {
	if err := r.ParseForm(); err != nil {
		return ""
	}
	return a.state.Load().flow.GetIdentityProviderIDForURLValues(r.Form)
}
