package authorize_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/internal/testenv/values"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/logfields"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

func TestCELPolicy(t *testing.T) {
	env := testenv.New(t)
	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		cfg.Options.DataSources = []config.DataSource{{
			Name: "hr", RecordType: "example.com/hr", ForeignKey: "user.email", Schema: map[string]string{"department": "string"},
		}}
		cfg.Options.AuthorizeLogFields = []logfields.AuthorizeLogField{logfields.AuthorizeLogFieldPolicyExplanation}
	}))
	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "alice@example.com"}, {Email: "bob@other.com"}}))
	up := upstreams.HTTP(nil, upstreams.WithDisplayName("Echo"))
	up.Handle("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	route := func(name, ppl string) testenv.Route {
		return up.Route().From(env.SubdomainURL(name)).To(values.Bind(up.Addr(), func(addr string) string { return "http://" + addr })).PPL(ppl)
	}
	routes := map[string]testenv.Route{
		"office":    route("office", `allow: source.ip.inCIDR("127.0.0.0/8") || user.authenticated`),
		"elsewhere": route("elsewhere", `allow: source.ip.inCIDR("10.0.0.0/8") || user.domain == "example.com"`),
		"ppl": route("ppl", `
- allow: {and: [{authenticated_user: true}]}
- deny: {and: [{email: bob@other.com}]}
`),
		"readonly": route("readonly", `
- allow: user.domain == "example.com"
- deny: http.method == "POST"
`),
		"device":  route("device", `{allow: user.authenticated, deny: "!device.approved"}`),
		"hr":      route("hr", `allow: has(data.hr) && data.hr.department == "Engineering"`),
		"unknown": route("unknown", `allow: '"admins" in user.groups.ids'`),
	}
	env.AddUpstream(up)
	env.Start()
	snippets.WaitStartupComplete(env)

	_, err := env.NewDataBrokerServiceClient().Put(env.Context(), &databroker.PutRequest{Records: []*databroker.Record{{
		Type: "example.com/hr",
		Id:   "alice@example.com",
		Data: protoutil.NewAny(protoutil.ToStruct(map[string]string{"department": "Engineering"}).GetStructValue()),
	}}})
	require.NoError(t, err)
	logs := env.NewLogRecorder()

	// a client without cookies
	fresh := func(followRedirects bool) upstreams.RequestOption {
		return upstreams.ClientHook(func(c *http.Client) *http.Client {
			jar, _ := cookiejar.New(nil)
			next := *c
			next.Jar = jar
			if !followRedirects {
				next.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			}
			return &next
		})
	}
	for _, tc := range []struct {
		route, method, as string
		status            int
	}{
		{"office", "GET", "", http.StatusOK},
		{"elsewhere", "GET", "", http.StatusFound},
		{"elsewhere", "GET", "alice@example.com", http.StatusOK},
		{"elsewhere", "GET", "bob@other.com", http.StatusForbidden},
		{"ppl", "GET", "", http.StatusFound},
		{"ppl", "GET", "alice@example.com", http.StatusOK},
		{"ppl", "GET", "bob@other.com", http.StatusForbidden},
		{"readonly", "POST", "", http.StatusForbidden},
		{"readonly", "GET", "", http.StatusFound},
		{"readonly", "GET", "alice@example.com", http.StatusOK},
		{"hr", "GET", "", http.StatusFound},
		{"hr", "GET", "alice@example.com", http.StatusOK},
		{"hr", "GET", "bob@other.com", http.StatusForbidden},
		{"unknown", "GET", "alice@example.com", http.StatusForbidden},
	} {
		t.Run(fmt.Sprintf("%s %s as %q", tc.method, tc.route, tc.as), func(t *testing.T) {
			opts := []upstreams.RequestOption{upstreams.Path("/"), fresh(tc.as != "")}
			if tc.as != "" {
				opts = append(opts, upstreams.AuthenticateAs(tc.as))
			}
			resp, err := up.Do(tc.method, routes[tc.route], opts...)
			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, tc.status, resp.StatusCode)
		})
	}
	t.Run("portal lists what the user may open", func(t *testing.T) {
		for as, want := range map[string][]string{
			"alice@example.com": {"device", "elsewhere", "hr", "office", "ppl", "readonly"},
			"bob@other.com":     {"device", "elsewhere", "hr", "office", "ppl"},
		} {
			resp, err := up.Get(routes["office"], upstreams.Path("/.pomerium/api/v1/routes"), fresh(true), upstreams.AuthenticateAs(as))
			require.NoError(t, err)
			var body struct {
				Routes []struct{ From string }
			}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			resp.Body.Close()
			var got []string
			for _, r := range body.Routes {
				u, err := url.Parse(r.From)
				require.NoError(t, err)
				name, _, _ := strings.Cut(u.Hostname(), ".")
				got = append(got, name)
			}
			slices.Sort(got)
			assert.Equal(t, want, got, as)
		}
	})
	t.Run("device enrollment", func(t *testing.T) {
		resp, err := up.Get(routes["device"], upstreams.Path("/"), fresh(true), upstreams.AuthenticateAs("alice@example.com"))
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Contains(t, resp.Request.URL.Path, "webauthn")
	})
	t.Run("explanations are logged", func(t *testing.T) {
		assert.Contains(t, fmt.Sprint(logs.Logs()), "refused by a deny rule")
	})
}
