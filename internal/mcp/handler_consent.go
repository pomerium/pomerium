package mcp

import (
	"net/http"
	"net/url"
	"path"

	"github.com/pomerium/pomerium/internal/log"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/ui"
)

// serveConsentPage asks the user to approve the MCP client on this route.
// The authorization request ID is the form's CSRF token: it is unguessable,
// and AuthorizeConsent accepts it only from the user it was created for.
func serveConsentPage(
	w http.ResponseWriter,
	r *http.Request,
	authReqID string,
	req *oauth21proto.AuthorizationRequest,
	client *rfc7591v1.ClientRegistration,
	info ServerHostInfo,
) {
	data := map[string]any{
		"authReqId":   authReqID,
		"clientId":    req.GetClientId(),
		"clientName":  client.GetResponseMetadata().GetClientName(),
		"redirectUri": req.GetRedirectUri(),
		"routeUrl":    info.URL,
	}
	if info.UpstreamOAuth2 != nil {
		data["scopes"] = info.UpstreamOAuth2.Scopes
	}

	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	if err := ui.ServePage(w, r, "MCPConsent", "Authorize MCP Client", data); err != nil {
		log.Ctx(r.Context()).Error().Err(err).Msg("mcp/authorize: failed to serve consent page")
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

// AuthorizeConsent handles the form of the consent page.
func (srv *Handler) AuthorizeConsent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	claims, err := getClaimsFromRequest(r)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/authorize-consent: failed to get claims from request")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	userID, _ := getUserIDFromClaims(claims)
	info, _ := srv.hosts.GetServerHostInfo(stripPort(r.Host))

	authReqID := r.PostFormValue("auth_req_id")
	authReq, err := srv.storage.GetAuthorizationRequest(ctx, authReqID)
	if err != nil || authReq.GetUserId() != userID || info.RouteID == "" {
		log.Ctx(ctx).Error().Err(err).
			Str("auth-req-id", authReqID).
			Str("user-id", userID).
			Str("host", r.Host).
			Msg("mcp/authorize-consent: invalid consent request")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// An approval sends the user back to the authorization endpoint, which creates a new request.
	if err := srv.storage.DeleteAuthorizationRequest(ctx, authReqID); err != nil {
		log.Ctx(ctx).Error().Err(err).Str("id", authReqID).Msg("mcp/authorize-consent: failed to delete authorization request")
	}

	if r.PostFormValue("confirm") != "true" {
		to, err := url.Parse(authReq.GetRedirectUri())
		if err != nil {
			log.Ctx(ctx).Error().Err(err).Msg("mcp/authorize-consent: failed to parse redirect uri")
			http.Error(w, "invalid redirect uri", http.StatusBadRequest)
			return
		}
		q := to.Query()
		q.Set("error", "access_denied")
		q.Set("state", authReq.GetState())
		q.Set("iss", (&url.URL{Scheme: "https", Host: r.Host}).String())
		to.RawQuery = q.Encode()
		http.Redirect(w, r, to.String(), http.StatusFound)
		return
	}

	if err := srv.storage.PutMCPClientConsent(ctx, userID, info.RouteID, authReq.GetClientId()); err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/authorize-consent: failed to store consent")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, path.Join(srv.prefix, authorizationEndpoint)+"?"+r.URL.RawQuery, http.StatusSeeOther)
}
