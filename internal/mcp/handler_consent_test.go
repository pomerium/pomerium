package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/mcp/spec/mcpsec"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/testutil/spectest"
)

func TestAuthorizeConsent_RejectsInvalidRequest(t *testing.T) {
	t.Parallel()

	const (
		testHost   = "test.example.com"
		testUserID = "test-user"
	)

	for _, tc := range []struct {
		name        string
		host        string
		requestUser string
	}{
		{"request of another user", testHost, "other-user"},
		{"host without an MCP server route", "other.example.com", testUserID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spectest.Covers(t, mcpsec.ConsentPageImplementCSRFProtection)

			// PutMCPClientConsent and DeleteAuthorizationRequest panic if called.
			store := &authorizeTestStorage{
				getAuthorizationRequestFunc: func(context.Context, string) (*oauth21proto.AuthorizationRequest, error) {
					return &oauth21proto.AuthorizationRequest{
						ClientId:    "test-client-id",
						RedirectUri: new("https://client.example.com/callback"),
						UserId:      tc.requestUser,
					}, nil
				},
			}
			srv := newAuthorizeTestHandler(t, store,
				newAutoDiscoveryHosts(testHost, "test-route-id", "https://upstream.example.com"))

			form := url.Values{"auth_req_id": {"test-auth-req-id"}, "confirm": {"true"}}
			r := httptest.NewRequest(http.MethodPost,
				"https://"+tc.host+"/.pomerium/mcp/authorize", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set(httputil.HeaderPomeriumJWTAssertion, makeTestJWT(t, "test-session", testUserID))

			w := httptest.NewRecorder()
			srv.AuthorizeConsent(w, r)

			assert.Equal(t, http.StatusBadRequest, w.Code)
		})
	}
}
