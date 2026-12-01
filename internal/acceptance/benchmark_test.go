//go:build acceptance

package acceptance

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/publicsuffix"

	"github.com/pomerium/pomerium/internal/testutil/forms"
)

// These benchmarks run against a stack started with `make up` (see the bench
// target in the Makefile, which also skips TestAcceptance).

const (
	benchRouteURL = "https://app.localhost.pomerium.io:8443/by-domain"
	// alice@company.com is allowed on /by-domain. Source of truth for test
	// users: keycloak/pomerium-e2e-users-0.json.
	benchUsername = "alice@company.com"
	benchPassword = "password123"
)

func BenchmarkLoggedInUserAccess(b *testing.B) {
	client := newBenchClient(b)
	signIn(b, client, benchRouteURL)
	client.CheckRedirect = noRedirects

	for b.Loop() {
		requireStatus(b, client, benchRouteURL, http.StatusOK)
	}
}

func BenchmarkLoggedOutUserAccess(b *testing.B) {
	client := newBenchClient(b)
	client.CheckRedirect = noRedirects

	for b.Loop() {
		requireStatus(b, client, benchRouteURL, http.StatusFound)
	}
}

func noRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// newBenchClient returns a client that trusts the test CA and keeps cookies.
// Like the old integration benchmarks, it opens a new connection per request.
func newBenchClient(b *testing.B) *http.Client {
	b.Helper()
	caPEM, err := os.ReadFile(filepath.Join("certs", "ca.crt"))
	require.NoError(b, err, "run `make up` first to generate certificates")
	roots := x509.NewCertPool()
	require.True(b, roots.AppendCertsFromPEM(caPEM))

	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	require.NoError(b, err)

	return &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: roots},
		},
	}
}

// signIn follows the redirects from target to the Keycloak login form,
// submits it, and follows the redirects back.
func signIn(b *testing.B, client *http.Client, target string) {
	b.Helper()
	ctx := b.Context()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	require.NoError(b, err)
	res, err := client.Do(req)
	require.NoError(b, err)
	loginPage := res.Request.URL
	parsed := forms.Parse(res.Body)
	res.Body.Close()

	var login *forms.Form
	for i := range parsed {
		if _, ok := parsed[i].Inputs["username"]; ok {
			login = &parsed[i]
		}
	}
	require.NotNil(b, login, "no login form at %s", loginPage)
	login.Inputs["username"] = benchUsername
	login.Inputs["password"] = benchPassword

	req, err = login.NewRequestWithContext(ctx, loginPage)
	require.NoError(b, err)
	res, err = client.Do(req)
	require.NoError(b, err)
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	require.Equal(b, http.StatusOK, res.StatusCode, "sign-in ended at %s", res.Request.URL)
	require.Equal(b, target, res.Request.URL.String(), "sign-in should end at the route")
}

func requireStatus(b *testing.B, client *http.Client, url string, want int) {
	b.Helper()
	req, err := http.NewRequestWithContext(b.Context(), http.MethodGet, url, nil)
	require.NoError(b, err)
	res, err := client.Do(req)
	require.NoError(b, err)
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != want {
		b.Fatalf("GET %s: got status %d, want %d", url, res.StatusCode, want)
	}
}
