package handlers_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/internal/handlers"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/webauthn"
)

func getPage(t *testing.T, h http.Handler) string {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), "ZgotmplZ")
	assert.NotContains(t, w.Body.String(), "no value")
	return w.Body.String()
}

func testUserInfoData() handlers.UserInfoData {
	return handlers.UserInfoData{
		Session: &session.Session{
			Id:        "SESSION_ID",
			UserId:    "USER_ID",
			ExpiresAt: timestamppb.New(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)),
			Claims: map[string]*structpb.ListValue{
				"given_name": {Values: []*structpb.Value{structpb.NewStringValue("<Test>")}},
			},
			DeviceCredentials: []*session.Session_DeviceCredential{{
				TypeId:     "any",
				Credential: &session.Session_DeviceCredential_Id{Id: "CREDENTIAL_1"},
			}},
		},
		User: &user.User{Id: "USER_ID", DeviceCredentialIds: []string{"CREDENTIAL_1", "CREDENTIAL_2"}},
		WebAuthnCreationOptions: &webauthn.PublicKeyCredentialCreationOptions{
			Challenge: []byte("creation"),
			Timeout:   time.Minute,
		},
		WebAuthnRequestOptions: &webauthn.PublicKeyCredentialRequestOptions{Challenge: []byte("request")},
		WebAuthnURL:            "https://authenticate.example.com/.pomerium/webauthn?a=b&c=d",
	}
}

func TestUserInfo(t *testing.T) {
	t.Parallel()

	t.Run("signed out", func(t *testing.T) {
		t.Parallel()
		body := getPage(t, handlers.UserInfo(handlers.UserInfoData{}))
		assert.Contains(t, body, "User Details Not Available")
		assert.Contains(t, body, "Device Credentials Not Available")
		assert.NotContains(t, body, "Session ID")
	})
	t.Run("signed in", func(t *testing.T) {
		t.Parallel()
		body := getPage(t, handlers.UserInfo(testUserInfoData()))
		assert.Contains(t, body, "<code>SESSION_ID</code>")
		assert.Contains(t, body, "<code>USER_ID</code>")
		assert.Contains(t, body, "2030-01-02T03:04:05Z")
		assert.Regexp(t, `<th scope="row">Given Name</th>\s*<td>&lt;Test&gt;</td>`, body)
		assert.Contains(t, body, "Pomerium Enterprise")
		assert.NotContains(t, body, "Device Successfully Enrolled")
	})
	t.Run("devices", func(t *testing.T) {
		t.Parallel()
		data := testUserInfoData()
		body := getPage(t, handlers.UserInfo(data))
		assert.Regexp(t, `(?s)Current Session Device Credentials.*CREDENTIAL_1.*Other Device Credentials.*CREDENTIAL_2`, body)
		assert.Contains(t, body, `action="https://authenticate.example.com/.pomerium/webauthn?a=b&amp;c=d"`)
		assert.Contains(t, body, `"challenge":"Y3JlYXRpb24","timeout":60000`)
		assert.Contains(t, body, `disabled>Authenticate Existing Device`)

		data.WebAuthnRequestOptions.AllowCredentials = []webauthn.PublicKeyCredentialDescriptor{
			{Type: webauthn.PublicKeyCredentialTypePublicKey, ID: []byte("id")},
		}
		body = getPage(t, handlers.UserInfo(data))
		assert.NotContains(t, body, `disabled>Authenticate Existing Device`)
	})
	t.Run("groups", func(t *testing.T) {
		t.Parallel()
		data := testUserInfoData()
		data.IsEnterprise = true
		data.DirectoryGroups = []*directory.Group{{ID: "GROUP_ID", Name: "GROUP_NAME"}}
		body := getPage(t, handlers.UserInfo(data))
		assert.Contains(t, body, "GROUP_ID")
		assert.Contains(t, body, "GROUP_NAME")
		assert.NotContains(t, body, "Pomerium Enterprise")
	})
	t.Run("routes portal", func(t *testing.T) {
		t.Parallel()
		data := testUserInfoData()
		assert.Contains(t, getPage(t, handlers.UserInfo(data)), `href="/.pomerium/routes"`)
		data.RuntimeFlags = map[string]bool{"routes_portal": false}
		assert.NotContains(t, getPage(t, handlers.UserInfo(data)), `href="/.pomerium/routes"`)
	})
}

func TestDeviceEnrolled(t *testing.T) {
	t.Parallel()

	body := getPage(t, handlers.DeviceEnrolled(testUserInfoData()))
	assert.Contains(t, body, "Device Successfully Enrolled")
	assert.Contains(t, body, `<div id="devices" class="subpage default">`)
}

func TestServeSessionBindingInfo(t *testing.T) {
	t.Parallel()

	body := getPage(t, handlers.ServeSessionBindingInfo(handlers.SessionInfoData{
		SessionData: []handlers.SessionBindingData{
			{
				SessionBindingID:         "sshkey-SHA256:ab+/c",
				Protocol:                 "ssh",
				IssuedAt:                 "ISSUED_AT",
				ExpiresAt:                "EXPIRES_AT",
				RevokeSessionBindingURL:  "/.pomerium/session_binding/revoke",
				RevokeIdentityBindingURL: "/.pomerium/identity_binding/revoke",
				DetailsSSH:               &handlers.ProtocolDetailsSSH{FingerprintID: "ab+/c", SourceAddress: "192.0.2.1:22"},
			},
			{SessionBindingID: "other", Protocol: "OTHER_PROTOCOL"},
		},
	}))
	assert.Contains(t, body, "192.0.2.1:22")
	assert.Contains(t, body, "ISSUED_AT")
	assert.Contains(t, body, "EXPIRES_AT")
	assert.Contains(t, body, `<form method="post" action="/.pomerium/session_binding/revoke">`)
	assert.Contains(t, body, `name="sessionBindingID" value="sshkey-SHA256:ab&#43;/c"`)
	assert.Contains(t, body, `<button class="button" disabled>Revoke</button>`, "should disable revoke without an identity binding")
	assert.NotContains(t, body, "OTHER_PROTOCOL", "should only show ssh bindings")
}
