//go:build integration

// Package main contains the pomerium integration tests
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/net/publicsuffix"
)

var IDP, ClusterType, AuthenticateFlow string

func TestMain(m *testing.M) {
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})

	flag.Parse()
	if testing.Verbose() {
		log.Logger = log.Logger.Level(zerolog.DebugLevel)
	} else {
		log.Logger = log.Logger.Level(zerolog.InfoLevel)
	}

	logger := log.With().Logger()
	ctx := logger.WithContext(context.Background())

	if err := waitForContainerHealthy(ctx); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "container services not healthy")
		os.Exit(1)
	}

	if err := waitForHealthy(ctx); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "services not healthy")
		os.Exit(1)
		return
	}

	setClusterInfo(ctx)

	status := m.Run()
	os.Exit(status)
}

type loggingRoundTripper struct {
	t         testing.TB
	transport http.RoundTripper
}

func (l loggingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if l.t != nil {
		l.t.Logf("%s %s", req.Method, req.URL.String())
	}
	return l.transport.RoundTrip(req)
}

// hostAddr returns the address to dial for addr. The URLs used by the tests have
// no port, but the cluster can publish 443 on a different host port by setting
// POMERIUM_HTTPS_PORT.
func hostAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "443" {
		return addr
	}
	if p := os.Getenv("POMERIUM_HTTPS_PORT"); p != "" {
		port = p
	}
	return net.JoinHostPort(host, port)
}

func dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, hostAddr(addr))
}

func dialQUIC(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	return quic.DialAddrEarly(ctx, hostAddr(addr), tlsCfg, cfg)
}

func getTransport(t testing.TB, useHTTP3 bool) http.RoundTripper {
	if t != nil {
		t.Helper()
	}

	rootCAs, err := x509.SystemCertPool()
	if err != nil {
		panic(err)
	}

	bs, err := os.ReadFile(filepath.Join(".", "tpl", "files", "ca.pem"))
	if err != nil {
		panic(err)
	}
	_ = rootCAs.AppendCertsFromPEM(bs)

	var transport http.RoundTripper
	if useHTTP3 {
		transport = &http3.Transport{
			Dial: dialQUIC,
			TLSClientConfig: &tls.Config{
				RootCAs: rootCAs,
			},
		}
	} else {
		transport = &http.Transport{
			DialContext:       dialContext,
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				RootCAs: rootCAs,
			},
		}
	}

	return loggingRoundTripper{t, transport}
}

func getClient(t testing.TB, useHTTP3 bool) *http.Client {
	if t != nil {
		t.Helper()
	}

	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		panic(err)
	}

	return &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: getTransport(t, useHTTP3),
		Jar:       jar,
	}
}

// Returns a new http.Client configured with the same settings as getClient(),
// as well as a pointer to the wrapped http.Transport, so that the
// http.Transport can be easily customized.
func getClientWithTransport(t testing.TB) (*http.Client, *http.Transport) {
	client := getClient(t, false)
	return client, client.Transport.(loggingRoundTripper).transport.(*http.Transport)
}

func waitForContainerHealthy(ctx context.Context) error {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "cannot create docker client")
		os.Exit(1)
	}
	ticker := time.NewTicker(time.Second * 3)
	defer ticker.Stop()

	checkContainers := func() error {
		cl, err := cli.ContainerList(ctx, client.ContainerListOptions{
			All: false,
		})

		if err != nil {
			return err
		}

		clusterPrefix := ""
		if cluster := strings.TrimSpace(os.Getenv("POMERIUM_INTEGRATION_CLUSTER")); cluster != "" {
			clusterPrefix = "/" + cluster
		}

		pomIds := []string{}

		for _, c := range cl.Items {
			if !strings.Contains(c.Image, "pomerium/pomerium") {
				continue
			}
			if clusterPrefix != "" && !slices.ContainsFunc(c.Names, func(name string) bool {
				return strings.HasPrefix(name, clusterPrefix+"-") || strings.HasPrefix(name, clusterPrefix+"_")
			}) {
				continue
			}
			pomIds = append(pomIds, c.ID)
		}

		if len(pomIds) == 0 {
			return fmt.Errorf("matched no pomerium containers")
		}
		for _, id := range pomIds {
			res, err := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
			if err != nil {
				return err
			}
			state := res.Container.State
			if state == nil || state.Health == nil {
				return fmt.Errorf("'%s' no health reported", id)
			}
			if state.Health.Status != container.Healthy {
				return fmt.Errorf("container %s to be healthy, got : %s", id, state.Health.Status)
			}
		}
		return nil
	}

	for {
		err := checkContainers()
		if err == nil {
			return nil
		}
		log.Ctx(ctx).Info().Err(err).Msg("waiting for container healthy")

		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-ticker.C:
		}
	}

}

func waitForHealthy(ctx context.Context) error {
	client := getClient(nil, false)
	check := func(endpoint string) error {
		reqCtx, clearTimeout := context.WithTimeout(ctx, time.Second)
		defer clearTimeout()

		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			return err
		}

		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()

		if res.StatusCode/100 != 2 {
			return fmt.Errorf("%s unavailable: %s", endpoint, res.Status)
		}

		log.Info().Int("status", res.StatusCode).Msgf("%s healthy", endpoint)

		return nil
	}

	ticker := time.NewTicker(time.Second * 3)
	defer ticker.Stop()

	endpoints := []string{
		"https://authenticate.localhost.pomerium.io/.well-known/pomerium/jwks.json",
		"https://mock-idp.localhost.pomerium.io/.well-known/jwks.json",
	}

	for {
		var err error
		for _, endpoint := range endpoints {
			err = check(endpoint)
			if err != nil {
				break
			}
		}
		if err == nil {
			return nil
		}

		log.Ctx(ctx).Info().Err(err).Msg("waiting for healthy")

		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-ticker.C:
		}
	}
}

func setClusterInfo(ctx context.Context) {
	IDP = "oidc"
	ClusterType = "single"
	AuthenticateFlow = "stateful"

	if cluster := strings.TrimSpace(os.Getenv("POMERIUM_INTEGRATION_CLUSTER")); cluster != "" {
		if deployment, flow, ok := strings.Cut(cluster, "-"); ok && deployment != "" && flow != "" {
			ClusterType, AuthenticateFlow = deployment, flow
			log.Info().Str("idp", IDP).Str("cluster-type", ClusterType).Str("authenticate-flow", AuthenticateFlow).Send()
			return
		}
		log.Warn().Str("POMERIUM_INTEGRATION_CLUSTER", cluster).Msg("ignoring invalid POMERIUM_INTEGRATION_CLUSTER, falling back to container inspection")
	}

	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		log.Error().Err(err).Msg("failed to create docker client")
		return
	}

	cl, err := cli.ContainerList(ctx, client.ContainerListOptions{})
	if err != nil {
		log.Error().Err(err).Msg("failed to retrieve docker containers")
	}
	for _, container := range cl.Items {
		for _, name := range container.Names {
			parts := regexp.MustCompile(`^/(\w+?)-(\w+?)[-_]pomerium.*$`).FindStringSubmatch(name)
			if len(parts) == 3 {
				ClusterType = parts[1]
				AuthenticateFlow = parts[2]
			}
		}
	}

	log.Info().
		Str("idp", IDP).
		Str("cluster-type", ClusterType).
		Str("authenticate-flow", AuthenticateFlow).
		Send()
}

func mustParseURL(str string) *url.URL {
	u, err := url.Parse(str)
	if err != nil {
		panic(err)
	}
	return u
}

func loadCertificate(t *testing.T, certName string) tls.Certificate {
	t.Helper()
	certFile := filepath.Join(".", "tpl", "files", certName+".pem")
	keyFile := filepath.Join(".", "tpl", "files", certName+"-key.pem")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func testHTTPClient(t *testing.T, f func(t *testing.T, client *http.Client)) {
	t.Helper()
	t.Run("http2", func(t *testing.T) { f(t, getClient(t, false)) })
	t.Run("http3", func(t *testing.T) { f(t, getClient(t, true)) })
}
