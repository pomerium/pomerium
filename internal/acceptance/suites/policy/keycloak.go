package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	keycloakOrigin = "http://keycloak.localhost.pomerium.io:8080"
	password       = "password123"
)

// Keycloak changes people and groups through its admin API.
type Keycloak struct {
	mu     sync.Mutex
	token  string
	expiry time.Time
	groups map[string]string
}

var keycloakClient = &http.Client{Transport: Transport("a")}

// A User is a person in Keycloak.
type User struct {
	ID    string
	Email string
}

func (k *Keycloak) authorization(ctx context.Context) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if time.Now().Before(k.expiry) {
		return k.token, nil
	}
	form := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {"admin"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, keycloakOrigin+"/realms/master/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := keycloakClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var body struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil || body.AccessToken == "" {
		return "", fmt.Errorf("keycloak admin sign-in: %s: %w", res.Status, err)
	}
	k.token = "Bearer " + body.AccessToken
	k.expiry = time.Now().Add(time.Duration(body.ExpiresIn) * time.Second / 2)
	return k.token, nil
}

func (k *Keycloak) call(ctx context.Context, method, path string, in, out any) (http.Header, error) {
	auth, err := k.authorization(ctx)
	if err != nil {
		return nil, err
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, keycloakOrigin+"/admin/realms/pomerium-e2e"+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	res, err := keycloakClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 300 {
		return nil, fmt.Errorf("keycloak: %s %s: %s: %s", method, path, res.Status, raw)
	}
	if out != nil {
		return res.Header, json.Unmarshal(raw, out)
	}
	return res.Header, nil
}

// Prepare sets how long tokens and sign-ins last.
func (k *Keycloak) Prepare(ctx context.Context, accessToken time.Duration) error {
	var realm map[string]any
	if _, err := k.call(ctx, http.MethodGet, "", nil, &realm); err != nil {
		return err
	}
	realm["accessTokenLifespan"] = int(accessToken.Seconds())
	realm["ssoSessionIdleTimeout"] = int((24 * time.Hour).Seconds())
	realm["ssoSessionMaxLifespan"] = int((24 * time.Hour).Seconds())
	if _, err := k.call(ctx, http.MethodPut, "", realm, nil); err != nil {
		return err
	}
	var groups []struct{ ID, Name string }
	if _, err := k.call(ctx, http.MethodGet, "/groups", nil, &groups); err != nil {
		return err
	}
	k.groups = map[string]string{}
	for _, g := range groups {
		k.groups[g.Name] = g.ID
	}
	return nil
}

// AddGroup creates a group.
func (k *Keycloak) AddGroup(ctx context.Context, name string) error {
	h, err := k.call(ctx, http.MethodPost, "/groups", map[string]any{"name": name}, nil)
	k.groups[name] = path.Base(h.Get("Location"))
	return err
}

// Create adds a person who can sign in with a password.
func (k *Keycloak) Create(ctx context.Context, name string, groups []string) (User, error) {
	paths := make([]string, len(groups))
	for i, g := range groups {
		paths[i] = "/" + g
	}
	u := User{Email: name + "@example.com"}
	h, err := k.call(ctx, http.MethodPost, "/users", map[string]any{
		"username": name, "email": u.Email, "emailVerified": true, "enabled": true,
		"firstName": name, "lastName": "Test", "groups": paths,
		"credentials": []any{map[string]any{"type": "password", "value": password, "temporary": false}},
	}, nil)
	if err != nil {
		return u, err
	}
	u.ID = path.Base(h.Get("Location"))
	return u, nil
}

// Find returns an existing person.
func (k *Keycloak) Find(ctx context.Context, name string) (User, error) {
	var users []User
	if _, err := k.call(ctx, http.MethodGet, "/users?exact=true&username="+url.QueryEscape(name), nil, &users); err != nil {
		return User{}, err
	}
	return users[0], nil
}

// Leave removes a person from a group and returns when Keycloak had accepted it.
func (k *Keycloak) Leave(ctx context.Context, u User, group string) (time.Time, error) {
	_, err := k.call(ctx, http.MethodDelete, "/users/"+u.ID+"/groups/"+k.groups[group], nil, nil)
	return time.Now(), err
}

// Disable stops an account from being used and returns when Keycloak had
// accepted it.
func (k *Keycloak) Disable(ctx context.Context, u User) (time.Time, error) {
	_, err := k.call(ctx, http.MethodPut, "/users/"+u.ID, map[string]any{"enabled": false}, nil)
	return time.Now(), err
}

// Delete removes an account and returns when Keycloak had accepted it.
func (k *Keycloak) Delete(ctx context.Context, u User) (time.Time, error) {
	_, err := k.call(ctx, http.MethodDelete, "/users/"+u.ID, nil, nil)
	return time.Now(), err
}
