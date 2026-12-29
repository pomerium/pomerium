package handlers_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/internal/handlers"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

func TestSignInSuccess(t *testing.T) {
	t.Parallel()

	render := func(data handlers.SignInSuccessData) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		handlers.SignInSuccess(data).ServeHTTP(w, r)
		assert.Equal(t, http.StatusOK, w.Code)
		return w.Body.String()
	}

	t.Run("full", func(t *testing.T) {
		t.Parallel()

		expiresAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
		body := render(handlers.SignInSuccessData{
			UserInfoData: handlers.UserInfoData{
				User: &user.User{
					Name: "Test <User>",
					Claims: map[string]*structpb.ListValue{
						"picture": {Values: []*structpb.Value{structpb.NewStringValue("https://example.com/me.png")}},
					},
				},
				RuntimeFlags: map[string]bool{"routes_portal": false},
			},
			Protocol:  "ssh",
			ExpiresAt: &expiresAt,
		})
		assert.Contains(t, body, "Sign in successful")
		assert.Contains(t, body, "<td>Test &lt;User&gt;</td>")
		assert.Contains(t, body, "<td>ssh</td>")
		assert.Contains(t, body, "<td>Wed, 02 Jan 2030 03:04:05 UTC</td>")
		assert.Contains(t, body, `src="https://example.com/me.png"`)
		assert.NotContains(t, body, `href="/.pomerium/routes"`)
	})
	t.Run("minimal", func(t *testing.T) {
		t.Parallel()

		body := render(handlers.SignInSuccessData{Protocol: "ssh"})
		assert.Contains(t, body, "<td>Until revoked</td>")
		assert.Contains(t, body, `href="/.pomerium/routes"`)
		assert.NotContains(t, body, "no value")
	})
}
