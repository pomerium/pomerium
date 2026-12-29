package handlers_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/internal/handlers"
)

func TestSignInVerify(t *testing.T) {
	t.Parallel()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	handlers.SignInVerify(handlers.SignInVerifyData{
		RedirectURL: "/.pomerium/sign_in?user_code=abc&x=y%2Fz",
		IssuedAt:    time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
		ExpiresAt:   time.Date(2030, 1, 2, 3, 6, 5, 0, time.UTC),
		SourceAddr:  "192.0.2.1:1234",
		Protocol:    "ssh",
	}).ServeHTTP(w, r)
	require.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()

	assert.Contains(t, body, "<td>ssh</td>")
	assert.Contains(t, body, "<td>192.0.2.1:1234</td>")
	assert.Contains(t, body, `datetime="2030-01-02T03:04:05Z"`)
	assert.Contains(t, body, `datetime="2030-01-02T03:06:05Z"`)

	forms := regexp.MustCompile(`(?s)<form.*?</form>`).FindAllString(body, -1)
	require.Len(t, forms, 2)
	for _, form := range forms {
		assert.Contains(t, form, `method="post"`)
		assert.Contains(t, form, `action="/.pomerium/sign_in?user_code=abc&amp;x=y%2Fz"`)
	}
	assert.Contains(t, forms[0], `name="confirm" value="false"`)
	assert.Contains(t, forms[1], `name="confirm" value="true"`)

	// create_id_binding is persisted even when confirm is false, so it must
	// only be submitted with the authorize form
	assert.NotContains(t, forms[0], "id=")
	assert.Contains(t, forms[1], `id="authorize-form"`)
	assert.Regexp(t, `<input type="checkbox" name="create_id_binding" value="true" form="authorize-form" />`, body)
}
