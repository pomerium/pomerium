package envoyconfig_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/interop"
	"google.golang.org/grpc/interop/grpc_testing"
	"google.golang.org/grpc/status"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
)

func Test_BuildLocalReplyConfig(t *testing.T) {
	t.Parallel()

	b := envoyconfig.Builder{}
	opts := config.NewDefaultOptions()
	opts.BrandingOptions = &configpb.Settings{
		LogoUrl:                    new("http://example.com/my%20branding%20logo.png"),
		ErrorMessageFirstParagraph: new("It's 100% broken."),
	}
	lrc, err := b.BuildLocalReplyConfig(opts)
	require.NoError(t, err)
	tmpl := string(lrc.Mappers[0].GetBodyFormatOverride().GetTextFormatSource().GetInlineBytes())
	assert.Equal(t, `{
  "requestId": "%STREAM_ID%",
  "status": "%RESPONSE_CODE%",
  "statusText": "%RESPONSE_CODE_DETAILS%"
}`, tmpl)
	tmpl = string(lrc.Mappers[1].GetBodyFormatOverride().GetTextFormatSource().GetInlineBytes())
	assert.Equal(t, `{
  "requestId": "%STREAM_ID%",
  "status": "%RESPONSE_CODE%",
  "statusText": "%RESPONSE_CODE_DETAILS%"
}`, tmpl)

	htmlMappers := lrc.Mappers[len(lrc.Mappers)-2:]
	assert.Equal(t, []string{"UC", "UF", "UH", "UMSDR", "UO", "UPE", "UR", "URX", "UT"},
		htmlMappers[0].GetFilter().GetResponseFlagFilter().GetFlags())
	assert.Contains(t, htmlMappers[1].GetFilter().GetResponseFlagFilter().GetFlags(), "NR")

	upstreamPage := string(htmlMappers[0].GetBodyFormatOverride().GetTextFormatSource().GetInlineBytes())
	assert.Contains(t, upstreamPage, "<h1>Error %RESPONSE_CODE%</h1>")
	assert.Contains(t, upstreamPage, "Error Text: %RESPONSE_CODE_DETAILS%")

	errorPage := string(htmlMappers[1].GetBodyFormatOverride().GetTextFormatSource().GetInlineBytes())
	assert.Contains(t, errorPage, "%RESPONSE_CODE% %RESPONSE_CODE_DETAILS%")
	assert.Contains(t, errorPage, "<p>It's 100%% broken.</p>")

	for _, page := range []string{upstreamPage, errorPage} {
		assert.Contains(t, page, "%STREAM_ID%")
		assert.Contains(t, page, `src="http://example.com/my%%20branding%%20logo.png"`)

		// all other % signs must be escaped or envoy will reject the config
		rest := strings.NewReplacer(
			"%%", "", "%RESPONSE_CODE%", "", "%RESPONSE_CODE_DETAILS%", "", "%STREAM_ID%", "",
		).Replace(page)
		assert.NotContains(t, rest, "%")
	}
}

func TestLocalReply(t *testing.T) {
	env := testenv.New(t)

	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		cfg.Options.BrandingOptions = &configpb.Settings{
			LogoUrl: new("http://example.com/my%20logo.png"),
		}
	}))

	httpUpstream := upstreams.HTTP(nil)
	httpUpstream.Handle("/abort", func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	})
	httpRoute := httpUpstream.Route().From(env.SubdomainURL("http1")).Policy(func(p *config.Policy) { p.AllowPublicUnauthenticatedAccess = true })
	env.AddUpstream(httpUpstream)

	grpcUpstream := upstreams.GRPC(insecure.NewCredentials())
	grpc_testing.RegisterTestServiceServer(grpcUpstream, interop.NewTestServer())
	grpcRoute := grpcUpstream.Route().
		From(env.SubdomainURL("grpc1")).
		Policy(func(p *config.Policy) { p.AllowPublicUnauthenticatedAccess = true })

	env.AddUpstream(grpcUpstream)
	env.Start()
	snippets.WaitStartupComplete(env)

	t.Run("grpc", func(t *testing.T) {
		// connect to an invalid from URL so that we get a 404 error
		cc, err := grpc.NewClient(strings.TrimPrefix(strings.Replace(grpcRoute.URL().Value(), "grpc1", "grpc2", -1), "https://"),
			grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(env.ServerCAs(), "")))
		require.NoError(t, err)
		t.Cleanup(func() { _ = cc.Close() })

		client := grpc_testing.NewTestServiceClient(cc)
		_, err = client.EmptyCall(env.Context(), &grpc_testing.Empty{})
		s, ok := status.FromError(err)
		if assert.True(t, ok) {
			assert.Equal(t, codes.NotFound, s.Code())

			var details struct {
				RequestID  string `json:"requestId"`
				Status     string `json:"status"`
				StatusText string `json:"statusText"`
			}
			err = json.Unmarshal([]byte(s.Message()), &details)
			assert.NoError(t, err)
			assert.Equal(t, "404", details.Status)
			assert.Equal(t, "route_not_found", details.StatusText)
		}
	})
	t.Run("http", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, strings.Replace(httpRoute.URL().Value(), "http1", "http2", -1), nil)
		require.NoError(t, err)

		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusNotFound, res.StatusCode)

		bs, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.Contains(t, string(bs), "<!DOCTYPE html>")
		assert.Contains(t, string(bs), "404 route_not_found")
		assert.Contains(t, string(bs), `src="http://example.com/my%20logo.png"`)
	})
	t.Run("upstream error", func(t *testing.T) {
		res, err := http.DefaultClient.Get(httpRoute.URL().Value() + "/abort")
		require.NoError(t, err)
		defer res.Body.Close()
		assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)

		bs, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.Contains(t, string(bs), "<h1>Error 503</h1>")
		assert.Contains(t, string(bs), "Error Text: upstream_reset_before_response_started")
		assert.Contains(t, string(bs), `src="http://example.com/my%20logo.png"`)
		assert.NotContains(t, string(bs), "PLACEHOLDER")
	})
	t.Run("json", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, strings.Replace(httpRoute.URL().Value(), "http1", "http2", -1), nil)
		require.NoError(t, err)
		req.Header.Set("Accept", "application/json")

		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusNotFound, res.StatusCode)

		bs, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		var details struct {
			RequestID  string `json:"requestId"`
			Status     string `json:"status"`
			StatusText string `json:"statusText"`
		}
		err = json.Unmarshal(bs, &details)
		assert.NoError(t, err)
		assert.Equal(t, "404", details.Status)
		assert.Equal(t, "route_not_found", details.StatusText)
	})
}
