package envoyconfig_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
)

func TestKubernetesImpersonationHeaders(t *testing.T) {
	const saToken = "KUBERNETES-SERVICE-ACCOUNT-TOKEN"

	env := testenv.New(t)
	env.Add(scenarios.NewIDP([]*scenarios.User{
		{
			Email:  "user@example.com",
			Claims: map[string]any{"groups": []string{"group1", "group2"}},
		},
		{
			Email:  "comma@example.com",
			Claims: map[string]any{"groups": []string{"eng,ops", "dev"}},
		},
	}))

	// The upstream stands in for the Kubernetes API server and echoes every
	// value it received for each header, so the test can tell one header with
	// a comma-joined value apart from repeated headers.
	up := upstreams.HTTP(nil, upstreams.WithDisplayName("KubernetesAPI"))
	up.Handle("/", func(w http.ResponseWriter, r *http.Request) {
		out := make(map[string][]string)
		for _, k := range []string{"Authorization", "Impersonate-User", "Impersonate-Group", "Impersonate-Extra-Scopes"} {
			if vs := r.Header.Values(k); len(vs) > 0 {
				out[k] = vs
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	// The test client keeps one session per route, so each user gets a route.
	newRoute := func(subdomain string) testenv.Route {
		return up.Route().
			From(env.SubdomainURL(subdomain)).
			Policy(func(p *config.Policy) {
				p.AllowAnyAuthenticatedUser = true
				p.KubernetesServiceAccountToken = saToken
			})
	}
	route := newRoute("kubernetes")
	commaRoute := newRoute("kubernetes-comma")
	publicRoute := up.Route().
		From(env.SubdomainURL("kubernetes-public")).
		Policy(func(p *config.Policy) {
			p.AllowPublicUnauthenticatedAccess = true
			p.KubernetesServiceAccountToken = saToken
		})
	env.AddUpstream(up)

	env.Start()
	snippets.WaitStartupComplete(env)

	get := func(t *testing.T, r testenv.Route, email string, opts ...upstreams.RequestOption) map[string][]string {
		t.Helper()
		resp, err := up.Get(r, append([]upstreams.RequestOption{upstreams.AuthenticateAs(email)}, opts...)...)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var got map[string][]string
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
		return got
	}

	t.Run("groups are sent as separate headers", func(t *testing.T) {
		assert.Equal(t, map[string][]string{
			"Authorization":     {"Bearer " + saToken},
			"Impersonate-User":  {"user@example.com"},
			"Impersonate-Group": {"group1", "group2"},
		}, get(t, route, "user@example.com"))
	})

	t.Run("group names containing commas are preserved", func(t *testing.T) {
		assert.Equal(t, map[string][]string{
			"Authorization":     {"Bearer " + saToken},
			"Impersonate-User":  {"comma@example.com"},
			"Impersonate-Group": {"eng,ops", "dev"},
		}, get(t, commaRoute, "comma@example.com"))
	})

	t.Run("client impersonation headers are replaced", func(t *testing.T) {
		assert.Equal(t, map[string][]string{
			"Authorization":     {"Bearer " + saToken},
			"Impersonate-User":  {"user@example.com"},
			"Impersonate-Group": {"group1", "group2"},
		}, get(t, route, "user@example.com", upstreams.Headers(map[string]string{
			"Impersonate-User":         "admin@example.com",
			"Impersonate-Group":        "system:masters",
			"Impersonate-Extra-Scopes": "everything",
		})))
	})

	// Without a user to impersonate, Kubernetes would run the request as the
	// service account itself, so no credentials may be sent.
	t.Run("no authorization without a user", func(t *testing.T) {
		resp, err := up.Get(publicRoute, upstreams.Headers(map[string]string{
			"Authorization": "Bearer client-token",
		}))
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var got map[string][]string
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
		assert.Empty(t, got)
	})
}
