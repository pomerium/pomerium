package ui

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAvatarURL(t *testing.T) {
	t.Parallel()

	claims := func(picture any) map[string]any {
		return map[string]any{"claims": map[string]any{"picture": picture}}
	}

	assert.Equal(t, "", avatarURL(nil))
	assert.Equal(t, "", avatarURL(map[string]any{"user": map[string]any(nil)}))
	assert.Equal(t, "", avatarURL(map[string]any{"user": claims([]any{})}))
	assert.Equal(t, "", avatarURL(map[string]any{"user": claims([]any{microsoftGraphPhotoURL})}))
	assert.Equal(t, "https://a", avatarURL(map[string]any{"user": claims([]any{"https://a"}), "profile": claims("https://b")}))
	assert.Equal(t, "https://b", avatarURL(map[string]any{"user": map[string]any(nil), "profile": claims("https://b")}))
}
