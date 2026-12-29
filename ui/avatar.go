package ui

// The Microsoft Graph photo URL requires an access token, so it can't be displayed.
const microsoftGraphPhotoURL = "https://graph.microsoft.com/v1.0/me/photo/$value"

// avatarURL returns the picture claim of the user or profile in the page data.
// It returns an empty string if there isn't one.
func avatarURL(data map[string]any) string {
	for _, key := range []string{"user", "profile"} {
		m, _ := data[key].(map[string]any)
		claims, _ := m["claims"].(map[string]any)
		picture := claims["picture"]
		if vs, ok := picture.([]any); ok && len(vs) > 0 {
			picture = vs[0]
		}
		if s, ok := picture.(string); ok && s != "" && s != microsoftGraphPhotoURL {
			return s
		}
	}
	return ""
}
