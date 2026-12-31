package evaluator

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	envoy_config_cluster_v3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/internal/headertemplate"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/sessions/header"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/logfields"
	"github.com/pomerium/pomerium/pkg/telemetry/requestid"
)

// A headersEvaluatorEvaluation is a single evaluation of the headers evaluator.
type headersEvaluatorEvaluation struct {
	evaluator *HeadersEvaluator
	request   *Request
	response  *HeadersResponse
	now       time.Time

	gotSessionOrServiceAccount bool
	cachedSession              *session.Session
	cachedServiceAccount       *user.ServiceAccount

	gotUser    bool
	cachedUser *user.User

	gotDirectoryUser    bool
	cachedDirectoryUser *structpb.Struct

	gotJWTPayloadJTI    bool
	cachedJWTPayloadJTI string

	gotJWTPayload    bool
	cachedJWTPayload map[string]any

	gotSignedJWT    bool
	cachedSignedJWT string

	gotParsedClientCert    bool
	cachedParsedClientCert *x509.Certificate
}

func newHeadersEvaluatorEvaluation(evaluator *HeadersEvaluator, request *Request, now time.Time) *headersEvaluatorEvaluation {
	return &headersEvaluatorEvaluation{
		evaluator: evaluator,
		request:   request,
		response: &HeadersResponse{
			Headers:             make(http.Header),
			AdditionalLogFields: make(map[logfields.AuthorizeLogField]any),
		},
		now: now,
	}
}

func (e *headersEvaluatorEvaluation) execute(ctx context.Context) (*HeadersResponse, error) {
	err := e.fillHeaders(ctx)
	return e.response, err
}

// fillJWTAssertionHeader sets X-Pomerium-Jwt-Assertion on internal requests
// and routes with pass_identity_headers enabled. Routes referencing
// ${pomerium.jwt} in set_request_headers sign lazily in fillSetRequestHeaders.
func (e *headersEvaluatorEvaluation) fillJWTAssertionHeader(ctx context.Context) {
	if !e.request.IsInternal && !e.request.PassIdentityHeaders {
		return
	}
	e.response.Headers.Add(httputil.HeaderPomeriumJWTAssertion, e.getSignedJWT(ctx))
}

func (e *headersEvaluatorEvaluation) fillJWTClaimHeaders(ctx context.Context) error {
	claims, err := e.getJWTPayload(ctx)
	if err != nil {
		return err
	}
	for headerName, claimKey := range e.evaluator.store.GetJWTClaimHeaders() {
		claim, ok := claims[claimKey]
		if !ok {
			e.response.Headers.Add(headerName, "")
			continue
		}
		e.response.Headers.Add(headerName, getHeaderStringValue(claim))
	}
	return nil
}

func (e *headersEvaluatorEvaluation) fillMCPHeaders(_ context.Context) error {
	if e.request == nil || e.request.Policy == nil || e.request.Policy.MCP == nil || e.request.Session.ID == "" {
		return nil
	}

	p := e.evaluator.store.GetMCPAccessTokenProvider()
	if p == nil {
		return nil
	}

	if e.request.Policy.IsMCPClient() {
		accessToken, err := p.GetCrossHostAccessToken(e.request.Session.ID, time.Now().Add(5*time.Minute))
		if err != nil {
			return fmt.Errorf("authorize/header-evaluator: error getting MCP access token: %w", err)
		}
		e.response.Headers.Set(httputil.HeaderAuthorization, "Bearer "+accessToken)
		return nil
	}

	// For MCP server routes, strip the Authorization header; ext_proc handles upstream token injection.
	e.response.HeadersToRemove = append(e.response.HeadersToRemove, httputil.HeaderAuthorization)
	return nil
}

func (e *headersEvaluatorEvaluation) fillKubernetesHeaders(ctx context.Context) {
	if e.request.Policy == nil {
		return
	}

	token, err := e.request.Policy.GetKubernetesServiceAccountToken()
	if err != nil || token == "" {
		return
	}

	// Without a user to impersonate, Kubernetes would run the request as the
	// service account itself, so no credentials are sent at all.
	impersonateUser := e.getJWTPayloadEmail(ctx)
	if impersonateUser == "" {
		e.response.HeadersToRemove = append(e.response.HeadersToRemove, httputil.HeaderAuthorization)
		return
	}

	e.response.Headers.Add(httputil.HeaderAuthorization, "Bearer "+token)

	// user and groups are passed as metadata rather than set directly as headers
	// so that we can send multiple headers with the same name (when set directly
	// they would be sent comma-joined, which kubernetes treats a single value)
	groups := e.getJWTPayloadGroups(ctx)
	groupValues := make([]*structpb.Value, len(groups))
	for i, group := range groups {
		groupValues[i] = structpb.NewStringValue(group)
	}
	e.setDynamicMetadata(envoyconfig.ImpersonateUserMetadataKey, structpb.NewStringValue(impersonateUser))
	e.setDynamicMetadata(envoyconfig.ImpersonateGroupsMetadataKey, structpb.NewListValue(&structpb.ListValue{Values: groupValues}))
}

func (e *headersEvaluatorEvaluation) setDynamicMetadata(key string, value *structpb.Value) {
	if e.response.DynamicMetadata == nil {
		e.response.DynamicMetadata = make(map[string]*structpb.Value)
	}
	e.response.DynamicMetadata[key] = value
}

func (e *headersEvaluatorEvaluation) fillGoogleCloudServerlessHeaders(ctx context.Context) {
	if e.request.Policy == nil || !e.request.Policy.EnableGoogleCloudServerlessAuthentication {
		return
	}

	var toAudience string
	for _, wu := range e.request.Policy.To {
		toAudience = "https://" + wu.URL.Hostname()
	}

	h, err := getGoogleCloudServerlessHeaders(e.evaluator.store.GetGoogleCloudServerlessAuthenticationServiceAccount(), toAudience)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("authorize/header-evaluator: error retrieving google cloud serverless headers")
		return
	}
	for k, v := range h {
		e.response.Headers.Add(k, v)
	}
}

func (e *headersEvaluatorEvaluation) fillRoutingKeyHeaders() {
	if e.request.Policy == nil {
		return
	}

	if e.request.Session.ID != "" && (e.request.Policy.LoadBalancingPolicy.Value.ToEnvoy() == envoy_config_cluster_v3.Cluster_RING_HASH ||
		e.request.Policy.LoadBalancingPolicy.Value.ToEnvoy() == envoy_config_cluster_v3.Cluster_MAGLEV) {
		e.response.Headers.Add(httputil.HeaderPomeriumRoutingKey, cryptoSHA256(e.request.Session.ID))
	}
}

func (e *headersEvaluatorEvaluation) fillSetRequestHeaders(ctx context.Context) {
	if e.request.Policy == nil {
		return
	}

	for k, v := range e.request.Policy.SetRequestHeaders {
		e.response.Headers.Add(k, headertemplate.Render(v, func(ref []string) string {
			switch {
			case slices.Equal(ref, []string{"pomerium", "access_token"}):
				s, _ := e.getSessionOrServiceAccount(ctx)
				return s.GetOauthToken().GetAccessToken()
			case slices.Equal(ref, []string{"pomerium", "client_cert_san_dns"}):
				return e.getClientCertDNSNames()
			case slices.Equal(ref, []string{"pomerium", "client_cert_san_email"}):
				return e.getClientCertEmailAddresses()
			case slices.Equal(ref, []string{"pomerium", "client_cert_fingerprint"}):
				return e.getClientCertFingerprint()
			case slices.Equal(ref, []string{"pomerium", "id_token"}):
				s, _ := e.getSessionOrServiceAccount(ctx)
				return s.GetIdToken().GetRaw()
			case slices.Equal(ref, []string{"pomerium", "jwt"}):
				return e.getSignedJWT(ctx)
			case len(ref) > 3 && ref[0] == "pomerium" && ref[1] == "request" && ref[2] == "headers":
				return e.request.HTTP.Headers[httputil.CanonicalHeaderKey(ref[3])]
			}

			return ""
		}))
	}
}

func (e *headersEvaluatorEvaluation) fillHeaders(ctx context.Context) error {
	e.fillJWTAssertionHeader(ctx)
	if err := e.fillJWTClaimHeaders(ctx); err != nil {
		return err
	}
	err := e.fillMCPHeaders(ctx)
	if err != nil {
		return err
	}
	e.fillKubernetesHeaders(ctx)
	e.fillGoogleCloudServerlessHeaders(ctx)
	e.fillRoutingKeyHeaders()
	e.fillSetRequestHeaders(ctx)
	e.fillJWTAssertionForHeader(ctx)
	e.removeCallerCredentials()
	return nil
}

// fillJWTAssertionForHeader preserves the original user context across a
// chain of Pomerium-protected services: the caller's
// X-Pomerium-Jwt-Assertion-For header, or failing that its
// X-Pomerium-Jwt-Assertion header, is passed upstream as
// X-Pomerium-Jwt-Assertion-For.
//
// The value is carried over only if it is a JWT assertion signed by this
// Pomerium and not expired. Otherwise it is dropped, and any
// X-Pomerium-Jwt-Assertion-For header from the caller is removed, so the
// upstream never receives a value Pomerium did not issue. A value the route
// sets itself (via set_request_headers) is kept.
func (e *headersEvaluatorEvaluation) fillJWTAssertionForHeader(ctx context.Context) {
	jwtForKey := httputil.CanonicalHeaderKey(httputil.HeaderPomeriumJWTAssertionFor)
	if _, set := e.response.Headers[jwtForKey]; set {
		return
	}

	headers := e.request.HTTP.Headers
	source, rawJWT := jwtForKey, headers[jwtForKey]
	if rawJWT == "" {
		source = httputil.CanonicalHeaderKey(httputil.HeaderPomeriumJWTAssertion)
		rawJWT = headers[source]
	}
	if rawJWT != "" {
		err := verifyJWTAssertion(rawJWT, e.evaluator.store.GetJWTAssertionKeys(), e.now)
		if err == nil {
			e.response.Headers.Set(jwtForKey, rawJWT)
			return
		}
		log.Ctx(ctx).Debug().Err(err).Str("header", source).
			Msg("authorize/header-evaluator: not carrying over invalid JWT assertion")
	}

	if _, ok := headers[jwtForKey]; ok {
		e.removeCallerHeader(jwtForKey)
	}
}

// verifyJWTAssertion checks that rawJWT is signed with our own keys
func verifyJWTAssertion(rawJWT string, keys jose.JSONWebKeySet, now time.Time) error {
	tok, err := jwt.ParseSigned(rawJWT, cryptutil.SigningKeyAlgorithms)
	if err != nil {
		return fmt.Errorf("invalid JWT: %w", err)
	}
	var claims jwt.Claims
	if err := tok.Claims(keys, &claims); err != nil {
		return fmt.Errorf("invalid JWT signature: %w", err)
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{Time: now}, jwt.DefaultLeeway); err != nil {
		return fmt.Errorf("invalid JWT claims: %w", err)
	}
	return nil
}

// removeCallerCredentials strips the caller's credentials for Pomerium from
// the request, so they are not forwarded upstream: a Pomerium JWT in any form
// the session loader accepts, and the Authorization: Bearer token on routes
// whose bearer_token_format makes Pomerium authenticate from it. It also strips
// a caller's X-Pomerium-Jwt-Assertion when Pomerium does not sign its own.
//
// A header Pomerium sets itself (e.g. via set_request_headers) replaces the
// caller's and is kept. Internal requests are left alone: Pomerium's own
// handlers read the token.
func (e *headersEvaluatorEvaluation) removeCallerCredentials() {
	if e.request.IsInternal {
		return
	}
	headers := e.request.HTTP.Headers
	for _, name := range header.CredentialHeaders(headers) {
		e.removeCallerHeader(name)
	}
	assertionHeader := httputil.CanonicalHeaderKey(httputil.HeaderPomeriumJWTAssertion)
	if _, ok := headers[assertionHeader]; ok {
		e.removeCallerHeader(assertionHeader)
	}
	if _, ok := httputil.BearerToken(headers[httputil.HeaderAuthorization]); ok &&
		config.ConsumesBearerToken(e.request.BearerTokenFormat) {
		e.removeCallerHeader(httputil.HeaderAuthorization)
	}
}

// removeCallerHeader removes the caller's value of the canonical header name,
// unless Pomerium sets (possibly to an empty value) or already removes that
// header.
func (e *headersEvaluatorEvaluation) removeCallerHeader(name string) {
	if _, set := e.response.Headers[name]; set || slices.Contains(e.response.HeadersToRemove, name) {
		return
	}
	e.response.HeadersToRemove = append(e.response.HeadersToRemove, name)
}

func (e *headersEvaluatorEvaluation) getSessionOrServiceAccount(ctx context.Context) (*session.Session, *user.ServiceAccount) {
	if e.gotSessionOrServiceAccount {
		return e.cachedSession, e.cachedServiceAccount
	}

	e.gotSessionOrServiceAccount = true
	if e.request.Session.ID != "" {
		e.cachedServiceAccount, _ = e.evaluator.store.GetDataBrokerRecord(ctx, "type.googleapis.com/user.ServiceAccount", e.request.Session.ID).(*user.ServiceAccount)
	}

	if e.request.Session.ID != "" && e.cachedServiceAccount == nil {
		e.cachedSession, _ = e.evaluator.store.GetDataBrokerRecord(ctx, "type.googleapis.com/session.Session", e.request.Session.ID).(*session.Session)
	}
	if e.cachedSession != nil && e.cachedSession.GetImpersonateSessionId() != "" {
		e.cachedSession, _ = e.evaluator.store.GetDataBrokerRecord(ctx, "type.googleapis.com/session.Session", e.cachedSession.GetImpersonateSessionId()).(*session.Session)
	}
	return e.cachedSession, e.cachedServiceAccount
}

func (e *headersEvaluatorEvaluation) getUser(ctx context.Context) *user.User {
	if e.gotUser {
		return e.cachedUser
	}

	e.gotUser = true
	s, sa := e.getSessionOrServiceAccount(ctx)
	if sa != nil && sa.UserId != "" {
		e.cachedUser, _ = e.evaluator.store.GetDataBrokerRecord(ctx, "type.googleapis.com/user.User", sa.UserId).(*user.User)
	} else if s != nil && s.UserId != "" {
		e.cachedUser, _ = e.evaluator.store.GetDataBrokerRecord(ctx, "type.googleapis.com/user.User", s.UserId).(*user.User)
	}
	return e.cachedUser
}

func (e *headersEvaluatorEvaluation) getParsedClientCert() *x509.Certificate {
	if e.gotParsedClientCert {
		return e.cachedParsedClientCert
	}

	e.gotParsedClientCert = true
	e.cachedParsedClientCert, _ = cryptutil.ParsePEMCertificate([]byte(e.request.HTTP.ClientCertificate.Leaf))
	return e.cachedParsedClientCert
}

func (e *headersEvaluatorEvaluation) getClientCertDNSNames() string {
	cert := e.getParsedClientCert()
	if cert == nil {
		return ""
	}
	return commaSeparatedList(cert.DNSNames)
}

func (e *headersEvaluatorEvaluation) getClientCertEmailAddresses() string {
	cert := e.getParsedClientCert()
	if cert == nil {
		return ""
	}
	return commaSeparatedList(cert.EmailAddresses)
}

func commaSeparatedList(s []string) string {
	// Scrub any elements of s that contain a comma, to avoid parsing ambiguity.
	// Valid DNS names cannot contain a comma. Email addresses may technically
	// contain a comma in the local-part if quoted, but this is unlikely to be
	// well supported in practice.
	var scrubbed []string
	var i int
	for j := range s {
		if strings.Contains(s[j], ",") {
			scrubbed = append(scrubbed, s[i:j]...)
			i = j + 1
		}
	}
	if i > 0 {
		scrubbed = append(scrubbed, s[i:]...)
	} else {
		scrubbed = s // no elements of s contain a comma
	}
	return strings.Join(scrubbed, ",")
}

func (e *headersEvaluatorEvaluation) getClientCertFingerprint() string {
	cert := e.getParsedClientCert()
	if cert == nil {
		return ""
	}
	return cryptoSHA256(cert.Raw)
}

func (e *headersEvaluatorEvaluation) getDirectoryUser(ctx context.Context) *structpb.Struct {
	if e.gotDirectoryUser {
		return e.cachedDirectoryUser
	}

	e.gotDirectoryUser = true
	s, sa := e.getSessionOrServiceAccount(ctx)
	if sa != nil && sa.UserId != "" {
		e.cachedDirectoryUser, _ = e.evaluator.store.GetDataBrokerRecord(ctx, directory.UserRecordType, sa.UserId).(*structpb.Struct)
	} else if s != nil && s.UserId != "" {
		e.cachedDirectoryUser, _ = e.evaluator.store.GetDataBrokerRecord(ctx, directory.UserRecordType, s.UserId).(*structpb.Struct)
	}
	return e.cachedDirectoryUser
}

func (e *headersEvaluatorEvaluation) getGroupIDs(ctx context.Context) []string {
	du := e.getDirectoryUser(ctx)
	if groupIDs, ok := getStructStringSlice(du, "group_ids"); ok {
		return groupIDs
	}
	return make([]string, 0)
}

func (e *headersEvaluatorEvaluation) getJWTPayloadIss() string {
	issuerFormat := e.evaluator.store.GetDefaultJWTIssuerFormat()
	if e.request.Policy != nil && e.request.Policy.JWTIssuerFormat.IsSet {
		issuerFormat = e.request.Policy.JWTIssuerFormat.Value
	}
	switch issuerFormat {
	case configpb.IssuerFormat_IssuerURI:
		return fmt.Sprintf("https://%s/", e.request.HTTP.Hostname)
	default:
		return e.request.HTTP.Hostname
	}
}

func (e *headersEvaluatorEvaluation) getJWTPayloadAud() string {
	return e.request.HTTP.Hostname
}

func (e *headersEvaluatorEvaluation) getJWTPayloadJTI() string {
	if e.gotJWTPayloadJTI {
		return e.cachedJWTPayloadJTI
	}

	e.gotJWTPayloadJTI = true
	e.cachedJWTPayloadJTI = uuid.New().String()
	return e.cachedJWTPayloadJTI
}

func (e *headersEvaluatorEvaluation) getJWTPayloadIAT() int64 {
	return e.now.Unix()
}

func (e *headersEvaluatorEvaluation) getJWTPayloadExp() int64 {
	return e.now.Add(5 * time.Minute).Unix()
}

func (e *headersEvaluatorEvaluation) getJWTPayloadSub(ctx context.Context) string {
	return e.getJWTPayloadUser(ctx)
}

func (e *headersEvaluatorEvaluation) getJWTPayloadUser(ctx context.Context) string {
	s, sa := e.getSessionOrServiceAccount(ctx)
	if sa != nil {
		return sa.UserId
	}

	if s != nil {
		return s.UserId
	}

	return ""
}

func (e *headersEvaluatorEvaluation) getJWTPayloadEmail(ctx context.Context) string {
	du := e.getDirectoryUser(ctx)
	if v, ok := getStructString(du, "email"); ok {
		return v
	}

	u := e.getUser(ctx)
	if u != nil {
		return u.Email
	}

	return ""
}

func (e *headersEvaluatorEvaluation) getJWTPayloadGroups(ctx context.Context) []string {
	groups := e.getGroups(ctx)
	if groups == nil {
		// If there are no groups, marshal this claim as an empty list rather than a JSON null,
		// for better compatibility with third-party libraries.
		// See https://github.com/pomerium/pomerium/issues/5393 for one example.
		groups = []string{}
	}
	return groups
}

func (e *headersEvaluatorEvaluation) getGroups(ctx context.Context) []string {
	groupIDs := e.getGroupIDs(ctx)
	if len(groupIDs) > 0 {
		groupIDs = e.filterGroups(ctx, groupIDs)
		groups := make([]string, 0, len(groupIDs)*2)
		groups = append(groups, groupIDs...)
		groups = append(groups, e.getDataBrokerGroupNames(ctx, groupIDs)...)
		return groups
	}

	s, _ := e.getSessionOrServiceAccount(ctx)
	groups, _ := getClaimStringSlice(s, "groups")
	return groups
}

func (e *headersEvaluatorEvaluation) filterGroups(ctx context.Context, groups []string) []string {
	// Apply the global groups filter or the per-route groups filter, if either is enabled.
	filters := make([]config.JWTGroupsFilter, 0, 2)
	if f := e.evaluator.store.GetJWTGroupsFilter(); f.Enabled() {
		filters = append(filters, f)
	}
	if e.request.Policy != nil && e.request.Policy.JWTGroupsFilter.Enabled() {
		filters = append(filters, e.request.Policy.JWTGroupsFilter)
	}
	if len(filters) == 0 {
		return groups
	}

	filterFn := func(g string) bool {
		// A group should be included if it appears in either the global or the route-level filter list.
		for _, f := range filters {
			if f.IsAllowed(g) {
				return true
			}
		}
		return false
	}
	var included []string

	// Log the specifics of which groups were filtered out at Debug level.
	var excluded *zerolog.Array
	if log.Ctx(ctx).GetLevel() <= zerolog.DebugLevel {
		excluded = zerolog.Arr()
	}

	for _, g := range groups {
		if filterFn(g) {
			included = append(included, g)
		} else if excluded != nil {
			excluded.Str(g)
		}
	}
	if removedCount := len(groups) - len(included); removedCount > 0 {
		log.Ctx(ctx).Debug().
			Str("request-id", requestid.FromContext(ctx)).
			Array("removed-group-ids", excluded).
			Strs("remaining-group-ids", included).
			Msg("JWT group filtering removed groups")
		e.response.AdditionalLogFields[logfields.AuthorizeLogFieldRemovedGroupsCount] = removedCount
	}
	return included
}

func (e *headersEvaluatorEvaluation) getJWTPayloadSID() string {
	return e.request.Session.ID
}

func (e *headersEvaluatorEvaluation) getJWTPayloadName(ctx context.Context) string {
	s, _ := e.getSessionOrServiceAccount(ctx)
	if names, ok := getClaimStringSlice(s, "name"); ok {
		return strings.Join(names, ",")
	}

	u := e.getUser(ctx)
	if names, ok := getClaimStringSlice(u, "name"); ok {
		return strings.Join(names, ",")
	}

	return ""
}

func (e *headersEvaluatorEvaluation) getJWTPayload(ctx context.Context) (map[string]any, error) {
	if e.gotJWTPayload {
		return e.cachedJWTPayload, nil
	}

	e.gotJWTPayload = true
	e.cachedJWTPayload = map[string]any{
		"iss":    e.getJWTPayloadIss(),
		"aud":    e.getJWTPayloadAud(),
		"jti":    e.getJWTPayloadJTI(),
		"iat":    e.getJWTPayloadIAT(),
		"exp":    e.getJWTPayloadExp(),
		"sub":    e.getJWTPayloadSub(ctx),
		"user":   e.getJWTPayloadUser(ctx),
		"email":  e.getJWTPayloadEmail(ctx),
		"groups": e.getJWTPayloadGroups(ctx),
		"sid":    e.getJWTPayloadSID(),
		"name":   e.getJWTPayloadName(ctx),
	}

	s, _ := e.getSessionOrServiceAccount(ctx)
	u := e.getUser(ctx)

	for _, claimKey := range e.evaluator.store.GetJWTClaimHeaders() {
		// ignore base claims
		if _, ok := e.cachedJWTPayload[claimKey]; ok {
			continue
		}

		if vs, ok := getClaimStringSlice(s, claimKey); ok {
			e.cachedJWTPayload[claimKey] = strings.Join(vs, ",")
		} else if vs, ok := getClaimStringSlice(u, claimKey); ok {
			e.cachedJWTPayload[claimKey] = strings.Join(vs, ",")
		}
	}
	return e.cachedJWTPayload, nil
}

func (e *headersEvaluatorEvaluation) getSignedJWT(ctx context.Context) string {
	if e.gotSignedJWT {
		return e.cachedSignedJWT
	}

	e.gotSignedJWT = true
	signingKey := e.evaluator.store.GetSigningKey()
	if signingKey == nil {
		log.Ctx(ctx).Error().Msg("authorize/header-evaluator: missing signing key")
		return ""
	}

	signingOptions := new(jose.SignerOptions).
		WithType("JWT").
		WithHeader("kid", signingKey.KeyID).
		WithHeader("alg", signingKey.Algorithm)

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(signingKey.Algorithm),
		Key:       signingKey.Key,
	}, signingOptions)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("authorize/header-evaluator: error creating JWT signer")
		return ""
	}

	jwtPayload, err := e.getJWTPayload(ctx)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("authorize/header-evaluator: error creating JWT payload")
		return ""
	}
	bs, err := json.Marshal(jwtPayload)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("authorize/header-evaluator: error marshaling JWT payload")
		return ""
	}

	jwt, err := signer.Sign(bs)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("authorize/header-evaluator: error signing JWT")
		return ""
	}

	e.cachedSignedJWT, err = jwt.CompactSerialize()
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("authorize/header-evaluator: error serializing JWT")
		return ""
	}
	return e.cachedSignedJWT
}

func (e *headersEvaluatorEvaluation) getDataBrokerGroupNames(ctx context.Context, groupIDs []string) []string {
	groupNames := make([]string, 0, len(groupIDs))
	for _, groupID := range groupIDs {
		dg, _ := e.evaluator.store.GetDataBrokerRecord(ctx, directory.GroupRecordType, groupID).(*structpb.Struct)
		if name, ok := getStructString(dg, "name"); ok {
			groupNames = append(groupNames, name)
		}
	}
	return groupNames
}

type hasGetClaims interface {
	GetClaims() map[string]*structpb.ListValue
}

func getClaimStringSlice(msg hasGetClaims, field string) ([]string, bool) {
	if msg == nil {
		return nil, false
	}

	claims := msg.GetClaims()
	if claims == nil {
		return nil, false
	}

	lv, ok := claims[field]
	if !ok {
		return nil, false
	}

	strs := make([]string, 0, len(lv.Values))
	for _, v := range lv.Values {
		switch v := v.GetKind().(type) {
		case *structpb.Value_NumberValue:
			strs = append(strs, fmt.Sprint(v.NumberValue))
		case *structpb.Value_StringValue:
			strs = append(strs, v.StringValue)
		case *structpb.Value_BoolValue:
			strs = append(strs, fmt.Sprint(v.BoolValue))

		// just ignore these types
		case *structpb.Value_NullValue:
		case *structpb.Value_StructValue:
		case *structpb.Value_ListValue:
		}
	}
	return strs, true
}

func getStructString(s *structpb.Struct, field string) (string, bool) {
	if s == nil || s.Fields == nil {
		return "", false
	}

	v, ok := s.Fields[field]
	if !ok {
		return "", false
	}

	return fmt.Sprint(v.AsInterface()), true
}

func getStructStringSlice(s *structpb.Struct, field string) ([]string, bool) {
	if s == nil || s.Fields == nil {
		return nil, false
	}
	v, ok := s.Fields[field]
	if !ok {
		return nil, false
	}

	lv := v.GetListValue()
	if lv == nil {
		return nil, false
	}

	strs := make([]string, len(lv.Values))
	for i, vv := range lv.Values {
		sv, ok := vv.Kind.(*structpb.Value_StringValue)
		if !ok {
			return nil, false
		}
		strs[i] = sv.StringValue
	}
	return strs, true
}

func cryptoSHA256[T string | []byte](input T) string {
	output := sha256.Sum256([]byte(input))
	return hex.EncodeToString(output[:])
}

func getHeaderStringValue(obj any) string {
	v := reflect.ValueOf(obj)
	switch v.Kind() {
	case reflect.Slice:
		var str strings.Builder
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				str.WriteByte(',')
			}
			str.WriteString(getHeaderStringValue(v.Index(i).Interface()))
		}
		return str.String()
	}

	return fmt.Sprint(obj)
}
