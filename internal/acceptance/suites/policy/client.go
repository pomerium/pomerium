package policy

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pomerium/pomerium/integration/forms"
)

// local is where a service listens: a port on this machine, or a full address.
// URLs never change, so several deployments can run side by side.
func local(name, port string) string {
	at := cmp.Or(os.Getenv(name), port)
	if strings.Contains(at, ":") {
		return at
	}
	return net.JoinHostPort("127.0.0.1", at)
}

var (
	// GenDir holds the generated files of this deployment.
	GenDir = cmp.Or(os.Getenv("GEN"), ".gen")
	// CA is the certificate authority of this deployment.
	CA = x509.NewCertPool()
	// RunID keeps the names and request IDs of this process unique.
	RunID = strconv.FormatInt(time.Now().UnixMilli(), 36)

	replicas          = map[string]string{"a": local("PORT_A", "8443"), "b": local("PORT_B", "8444")}
	keycloakAddress   = local("PORT_KEYCLOAK", "8080")
	databrokerAddress = local("PORT_DATABROKER", "5443")
	recorderOrigin    = "http://" + local("PORT_RECORDER", "9100")
)

func init() {
	raw, _ := os.ReadFile(filepath.Join(GenDir, "certs/ca.crt"))
	CA.AppendCertsFromPEM(raw)
}

// docker runs a docker command with extra environment variables. Compose finds
// this deployment through COMPOSE_PROJECT_NAME.
func docker(ctx context.Context, env []string, args ...string) error {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

// Transport reaches one replica without changing any URL.
func Transport(replica string) *http.Transport {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 64,
		TLSClientConfig:     &tls.Config{RootCAs: CA},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch {
			case strings.HasSuffix(addr, ".localhost.pomerium.io:8443"):
				addr = replicas[replica]
			case "http://"+addr == keycloakOrigin:
				addr = keycloakAddress
			}
			return d.DialContext(ctx, network, addr)
		},
	}
}

// open loads a page as a browser does.
func open(ctx context.Context, c *http.Client, page string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/html")
	return c.Do(req)
}

func stoppedAt(res *http.Response) error {
	return fmt.Errorf("stopped at %s%s: %s", res.Request.URL.Host, res.Request.URL.Path, res.Status)
}

// SignIn opens an application, fills in the Keycloak form, visits the other
// applications in the same session and returns the cookies.
func SignIn(ctx context.Context, rt http.RoundTripper, name string, apps ...string) (http.CookieJar, error) {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Transport: rt, Timeout: 30 * time.Second}
	res, err := open(ctx, client, Origin(apps[0]))
	if err != nil {
		return nil, err
	}
	found := forms.Parse(res.Body)
	res.Body.Close()
	if len(found) == 0 {
		return nil, stoppedAt(res)
	}
	f := found[0]
	f.Inputs["username"], f.Inputs["password"] = name, password
	req, err := f.NewRequestWithContext(ctx, res.Request.URL)
	if err != nil {
		return nil, err
	}
	if res, err = client.Do(req); err != nil {
		return nil, err
	}
	for i, app := range apps {
		if i > 0 {
			if res, err = open(ctx, client, Origin(app)); err != nil {
				return nil, err
			}
		}
		res.Body.Close()
		if "https://"+res.Request.URL.Host != Origin(app) {
			return nil, stoppedAt(res)
		}
	}
	return jar, nil
}

// SignOut ends a session the way a browser does, from one application. It works
// on a copy of the cookies, so the caller still holds the old ones.
func SignOut(ctx context.Context, rt http.RoundTripper, jar http.CookieJar, app string) (ended time.Time, err error) {
	mine, _ := cookiejar.New(nil)
	for _, name := range []string{app, "authenticate"} {
		u, _ := url.Parse(Origin(name))
		mine.SetCookies(u, jar.Cookies(u))
	}
	client := &http.Client{Jar: mine, Transport: rt, Timeout: 30 * time.Second, CheckRedirect: func(_ *http.Request, via []*http.Request) error {
		from := via[len(via)-1].URL
		if ended.IsZero() && strings.HasPrefix(from.String(), Origin("authenticate")+"/.pomerium/sign_out") {
			ended = time.Now()
		}
		if len(via) > 10 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	res, err := open(ctx, client, Origin(app)+"/.pomerium/sign_out")
	if err != nil {
		return ended, err
	}
	res.Body.Close()
	if ended.IsZero() {
		return ended, stoppedAt(res)
	}
	return ended, nil
}

// A staticJar sends its cookies to every application, as a shared cookie domain
// would.
type staticJar map[string]string

func (staticJar) SetCookies(*url.URL, []*http.Cookie) {}

func (j staticJar) Cookies(*url.URL) []*http.Cookie {
	out := make([]*http.Cookie, 0, len(j))
	for name, value := range j {
		out = append(out, &http.Cookie{Name: name, Value: value})
	}
	return out
}
