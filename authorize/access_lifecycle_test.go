package authorize

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/internal/httputil"
	dtestutil "github.com/pomerium/pomerium/pkg/databrokerutil/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

type checkHarness struct {
	t      *testing.T
	authz  *Authorize
	db     databroker.DataBrokerServiceClient
	opts   *config.Options
	routes map[string]string // host -> routeID
}

func newCheckHarness(t *testing.T, db databroker.DataBrokerServiceClient, policies []config.Policy) *checkHarness {
	t.Helper()

	storage.GlobalCache.InvalidateAll()
	if db == nil {
		db = dtestutil.NewTestDatabroker(t)
	}

	opts := config.NewDefaultOptions()
	opts.AuthenticateURLString = "https://authenticate.example.com"
	opts.Provider = "oidc"
	opts.ProviderURL = "https://idp.example.com"
	opts.ClientID = "default-client"
	opts.ClientSecret = "default-secret"
	opts.SharedKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	opts.CookieSecret = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	opts.RuntimeFlags[config.RuntimeFlagAuthorizeUseSyncedData] = false
	opts.Policies = policies
	require.NoError(t, opts.Validate())

	cfg := config.New(opts)
	a, err := New(t.Context(), cfg)
	require.NoError(t, err)

	// Wire the in-memory test databroker without using the global cache across tests.
	state := *a.state.Load()
	state.dataBrokerClient = db
	state.syncQueriers = nil
	a.state.Store(&state)

	routes := make(map[string]string, len(policies))
	for i := range opts.Policies {
		p := &opts.Policies[i]
		id, err := p.RouteID()
		require.NoError(t, err)
		u, err := url.Parse(p.From)
		require.NoError(t, err)
		routes[u.Host] = id
	}

	return &checkHarness{t: t, authz: a, db: db, opts: opts, routes: routes}
}

func (h *checkHarness) putSession(ctx context.Context, s *session.Session, u *user.User) string {
	h.t.Helper()
	_, err := databroker.Put(ctx, h.db, u)
	require.NoError(h.t, err)
	res, err := session.Put(ctx, h.db, s)
	require.NoError(h.t, err)

	return h.writeHandle(&session.Handle{
		Id:                      s.Id,
		IdentityProviderId:      s.IdpId,
		DatabrokerServerVersion: new(res.GetServerVersion()),
		DatabrokerRecordVersion: new(res.GetRecord().GetVersion()),
	})
}

func (h *checkHarness) writeHandle(handle *session.Handle) string {
	h.t.Helper()
	rec := httptest.NewRecorder()
	require.NoError(h.t, h.authz.state.Load().sessionStore.WriteSessionHandle(rec, handle))
	cookies := rec.Result().Cookies()
	require.NotEmpty(h.t, cookies)
	return cookies[0].Name + "=" + cookies[0].Value
}

func (h *checkHarness) check(ctx context.Context, host, method, path, sourceIP, cookie string, extraHeaders map[string]string) *envoy_service_auth_v3.CheckResponse {
	h.t.Helper()
	routeID, ok := h.routes[host]
	require.True(h.t, ok, "unknown route host %q", host)

	headers := map[string]string{
		"accept":            "application/json",
		"x-forwarded-proto": "https",
		"x-request-id":      "req-1",
	}
	if cookie != "" {
		headers["cookie"] = cookie
	}
	maps.Copy(headers, extraHeaders)

	attrs := &envoy_service_auth_v3.AttributeContext{
		ContextExtensions: envoyconfig.MakeExtAuthzContextExtensions(false, routeID, 0),
		Request: &envoy_service_auth_v3.AttributeContext_Request{
			Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
				Method:  method,
				Scheme:  "https",
				Host:    host,
				Path:    path,
				Headers: headers,
			},
		},
	}
	if sourceIP != "" {
		attrs.Source = &envoy_service_auth_v3.AttributeContext_Peer{
			Address: &envoy_config_core_v3.Address{
				Address: &envoy_config_core_v3.Address_SocketAddress{
					SocketAddress: &envoy_config_core_v3.SocketAddress{
						Address: sourceIP,
					},
				},
			},
		}
	}

	res, err := h.authz.Check(ctx, &envoy_service_auth_v3.CheckRequest{Attributes: attrs})
	require.NoError(h.t, err)
	return res
}

func TestCheck_RequestContextReevaluated(t *testing.T) {
	pIP := config.Policy{
		From: "https://ip.example.com",
		To:   mustParseWeightedURLs(t, "https://upstream.example.com"),
		Policy: parsePPL(t, `
allow:
  and:
    - authenticated_user: true
    - source_ip: 10.20.30.0/24
    - http_path:
        starts_with: /allowed/
deny:
  or:
    - http_method:
        is: DELETE
`),
	}
	pOtherHost := config.Policy{
		From: "https://other.example.com",
		To:   mustParseWeightedURLs(t, "https://upstream.example.com"),
		Policy: parsePPL(t, `
allow:
  and:
    - authenticated_user: true
    - email:
        is: bob@example.com
`),
	}

	h := newCheckHarness(t, nil, []config.Policy{pIP, pOtherHost})
	idp, err := h.opts.GetIdentityProviderForPolicy(&h.opts.Policies[0])
	require.NoError(t, err)

	now := time.Now()
	cookie := h.putSession(t.Context(),
		session.Create(idp.GetId(), "sess-ctx", "user-1", now, time.Hour),
		&user.User{Id: "user-1", Email: "alice@example.com"},
	)

	for _, tc := range []struct {
		name     string
		host     string
		method   string
		path     string
		sourceIP string
		wantHTTP int
	}{
		{"allowed context", "ip.example.com", http.MethodGet, "/allowed/doc", "10.20.30.42", 0},
		{"disallowed source_ip", "ip.example.com", http.MethodGet, "/allowed/doc", "192.0.2.99", http.StatusForbidden},
		{"disallowed http_method", "ip.example.com", http.MethodDelete, "/allowed/doc", "10.20.30.42", http.StatusForbidden},
		{"disallowed http_path", "ip.example.com", http.MethodGet, "/private/doc", "10.20.30.42", http.StatusForbidden},
		{"disallowed host policy", "other.example.com", http.MethodGet, "/", "10.20.30.42", http.StatusForbidden},
		{"returning to allowed context", "ip.example.com", http.MethodGet, "/allowed/doc", "10.20.30.42", 0},
	} {
		res := h.check(t.Context(), tc.host, tc.method, tc.path, tc.sourceIP, cookie, nil)
		if tc.wantHTTP == 0 {
			assert.EqualValues(t, codes.OK, res.GetStatus().GetCode(), tc.name)
		} else {
			require.NotNil(t, res.GetDeniedResponse(), tc.name)
			assert.EqualValues(t, tc.wantHTTP, res.GetDeniedResponse().GetStatus().GetCode(), tc.name)
		}
	}
}

func TestCheck_IdentityProviderIsolation(t *testing.T) {
	routeDefault := config.Policy{
		From:                      "https://default-idp.example.com",
		To:                        mustParseWeightedURLs(t, "https://upstream.example.com"),
		AllowAnyAuthenticatedUser: true,
	}
	routePartner := config.Policy{
		From:                      "https://partner-idp.example.com",
		To:                        mustParseWeightedURLs(t, "https://upstream.example.com"),
		IDPClientID:               "partner-client",
		IDPClientSecret:           "partner-secret",
		AllowAnyAuthenticatedUser: true,
	}

	h := newCheckHarness(t, nil, []config.Policy{routeDefault, routePartner})
	defaultIDP, err := h.opts.GetIdentityProviderForPolicy(&h.opts.Policies[0])
	require.NoError(t, err)
	partnerIDP, err := h.opts.GetIdentityProviderForPolicy(&h.opts.Policies[1])
	require.NoError(t, err)
	require.NotEqual(t, defaultIDP.GetId(), partnerIDP.GetId(), "routes must resolve to distinct identity provider IDs")

	now := time.Now()
	u := &user.User{Id: "user-1", Email: "alice@example.com"}
	defaultCookie := h.putSession(t.Context(), session.Create(defaultIDP.GetId(), "sess-default", u.Id, now, time.Hour), u)
	partnerCookie := h.putSession(t.Context(), session.Create(partnerIDP.GetId(), "sess-partner", u.Id, now, time.Hour), u)

	for _, tc := range []struct {
		name   string
		host   string
		cookie string
		allow  bool
	}{
		{"default session on default route", "default-idp.example.com", defaultCookie, true},
		{"default session on partner route", "partner-idp.example.com", defaultCookie, false},
		{"partner session on partner route", "partner-idp.example.com", partnerCookie, true},
		{"partner session on default route", "default-idp.example.com", partnerCookie, false},
	} {
		res := h.check(t.Context(), tc.host, http.MethodGet, "/", "", tc.cookie, nil)
		if tc.allow {
			assert.EqualValues(t, codes.OK, res.GetStatus().GetCode(), tc.name)
		} else {
			require.NotNil(t, res.GetDeniedResponse(), tc.name)
			assert.EqualValues(t, http.StatusUnauthorized, res.GetDeniedResponse().GetStatus().GetCode(), tc.name)
		}
	}
}

func TestCheck_DeviceTrustChanges(t *testing.T) {
	routeDevice := config.Policy{
		From: "https://device.example.com",
		To:   mustParseWeightedURLs(t, "https://upstream.example.com"),
		Policy: parsePPL(t, `
allow:
  and:
    - authenticated_user: true
    - device:
        type: any
        approved: true
`),
	}

	h := newCheckHarness(t, nil, []config.Policy{routeDevice})
	idp, err := h.opts.GetIdentityProviderForPolicy(&h.opts.Policies[0])
	require.NoError(t, err)

	now := time.Now()
	u := &user.User{Id: "user-1", Email: "alice@example.com", DeviceCredentialIds: []string{"cred-1"}}
	s := session.Create(idp.GetId(), "sess-device", u.Id, now, time.Hour)
	s.DeviceCredentials = []*session.Session_DeviceCredential{{
		TypeId:     "any",
		Credential: &session.Session_DeviceCredential_Id{Id: "cred-1"},
	}}
	cookie := h.putSession(t.Context(), s, u)

	cred := &device.Credential{Id: "cred-1", TypeId: "any", EnrollmentId: "enroll-1", UserId: u.Id}
	enrollment := &device.Enrollment{Id: "enroll-1", TypeId: "any", UserId: u.Id, CredentialId: "cred-1", ApprovedBy: "admin-1"}
	require.NoError(t, device.PutCredential(t.Context(), h.db, cred))
	require.NoError(t, device.PutEnrollment(t.Context(), h.db, enrollment))

	// Approved device is allowed.
	res := h.check(t.Context(), "device.example.com", http.MethodGet, "/", "", cookie, nil)
	assert.EqualValues(t, codes.OK, res.GetStatus().GetCode(), "approved device should be allowed")

	// Revoking approval denies the existing session immediately on the next request.
	enrollment.ApprovedBy = ""
	require.NoError(t, device.PutEnrollment(t.Context(), h.db, enrollment))
	storage.GlobalCache.InvalidateAll()

	res = h.check(t.Context(), "device.example.com", http.MethodGet, "/", "", cookie, nil)
	require.NotNil(t, res.GetDeniedResponse())
	assert.EqualValues(t, httputil.StatusDeviceUnauthorized, res.GetDeniedResponse().GetStatus().GetCode(),
		"revoked device approval must deny with device-unauthorized status")

	// Re-approving restores access in the same session.
	enrollment.ApprovedBy = "admin-2"
	require.NoError(t, device.PutEnrollment(t.Context(), h.db, enrollment))
	storage.GlobalCache.InvalidateAll()

	res = h.check(t.Context(), "device.example.com", http.MethodGet, "/", "", cookie, nil)
	assert.EqualValues(t, codes.OK, res.GetStatus().GetCode(), "re-approved device should restore access")

	// Deleting the credential removes device trust and forces re-enrollment.
	_, err = device.DeleteCredential(t.Context(), h.db, cred.Id)
	require.NoError(t, err)
	storage.GlobalCache.InvalidateAll()

	res = h.check(t.Context(), "device.example.com", http.MethodGet, "/", "", cookie, map[string]string{"accept": "text/html"})
	require.NotNil(t, res.GetDeniedResponse())
	assert.EqualValues(t, http.StatusFound, res.GetDeniedResponse().GetStatus().GetCode(),
		"deleted device credential must redirect to WebAuthn enrollment")
	var location string
	for _, hdr := range res.GetDeniedResponse().GetHeaders() {
		if hdr.GetHeader().GetKey() == "Location" {
			location = hdr.GetHeader().GetValue()
		}
	}
	assert.Contains(t, location, "/.pomerium/webauthn")
}

// laggingQuerier is a synced cache that has not received any record yet. Like
// the real one, it cannot answer a request for a newer version than it has.
type laggingQuerier struct{ storage.Querier }

func (laggingQuerier) Query(_ context.Context, req *databroker.QueryRequest, _ ...grpc.CallOption) (*databroker.QueryResponse, error) {
	if req.GetMinimumRecordVersionHint() > 0 {
		return nil, storage.ErrUnavailable
	}
	return new(databroker.QueryResponse), nil
}

// The policy uses the session that Check validated, even if the cache of the
// proxy that receives the request has not received it yet.
func TestCheck_SessionWrittenOnAnotherNode(t *testing.T) {
	h := newCheckHarness(t, nil, []config.Policy{{
		From: "https://a.example.com", To: mustParseWeightedURLs(t, "https://upstream.example.com"),
		Policy: parsePPL(t, "allow: user.email == 'alice@example.com'"),
	}})
	state := *h.authz.state.Load()
	state.syncQueriers = map[string]storage.Querier{grpcutil.GetTypeURL(new(session.Session)): laggingQuerier{}}
	h.authz.state.Store(&state)
	idp, err := h.opts.GetIdentityProviderForPolicy(&h.opts.Policies[0])
	require.NoError(t, err)
	cookie := h.putSession(t.Context(),
		session.Create(idp.GetId(), "sess-new", "user-new", time.Now(), time.Hour), &user.User{Id: "user-new", Email: "alice@example.com"})
	res := h.check(t.Context(), "a.example.com", http.MethodGet, "/", "", cookie, nil)
	assert.NotNil(t, res.GetOkResponse(), "%v", res)
}
