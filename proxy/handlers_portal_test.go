package proxy

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/mcp"
	"github.com/pomerium/pomerium/proxy/portal"
	"github.com/pomerium/pomerium/ui"
)

func TestProxy_routesPortalJSON(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cfg := config.New(config.NewDefaultOptions())
	to, err := config.ParseWeightedUrls("https://to.example.com")
	require.NoError(t, err)
	cfg.Options.Routes = append(cfg.Options.Routes, config.Policy{
		Name:                             "public",
		Description:                      "PUBLIC ROUTE",
		LogoURL:                          "https://logo.example.com",
		From:                             "https://from.example.com",
		To:                               to,
		AllowPublicUnauthenticatedAccess: true,
	})
	proxy, err := New(ctx, cfg)
	require.NoError(t, err)

	r := httptest.NewRequest(http.MethodGet, "/.pomerium/api/v1/routes", nil)
	w := httptest.NewRecorder()

	router := httputil.NewRouter()
	router = proxy.registerDashboardHandlers(router, cfg.Options)
	router.ServeHTTP(w, r)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	assert.JSONEq(t, `{"routes":[
		{
			"id": "1013c6be524d7fbd",
			"name": "public",
			"from": "https://from.example.com",
			"type": "http",
			"description": "PUBLIC ROUTE",
			"logo_url": "https://logo.example.com"
		}
	]}`, w.Body.String())
}

func TestApplyMCPPortalInfo(t *testing.T) {
	t.Parallel()

	portalRoutes := []portal.Route{
		{Type: portal.RouteTypeMCP, From: "https://mcp.example.com"},
		{Type: portal.RouteTypeMCP, From: "https://unknown.example.com"},
		{Type: portal.RouteTypeHTTP, From: "https://http.example.com"},
	}
	expiry := time.Date(2026, 9, 21, 10, 0, 0, 0, time.UTC)
	infos := []mcp.PortalRouteInfo{
		{
			Host:                  "mcp.example.com",
			ServerURL:             "https://mcp.example.com",
			Connected:             true,
			TokenExpiresAt:        expiry,
			RefreshTokenAvailable: true,
		},
	}

	applyMCPPortalInfo(t.Context(), portalRoutes, infos)

	assert.True(t, portalRoutes[0].MCPConnected)
	assert.Equal(t, expiry, portalRoutes[0].MCPTokenExpiresAt)
	assert.True(t, portalRoutes[0].MCPRefreshTokenAvailable)
	assert.Equal(t,
		"https://mcp.example.com/.pomerium/mcp/connect?redirect_url=https%3A%2F%2Fmcp.example.com%2F.pomerium%2Froutes",
		portalRoutes[0].MCPConnectURL)

	// routes with no matching MCP info, and non-MCP routes, are left untouched.
	assert.False(t, portalRoutes[1].MCPConnected)
	assert.Empty(t, portalRoutes[1].MCPConnectURL)
	assert.False(t, portalRoutes[2].MCPConnected)
	assert.Empty(t, portalRoutes[2].MCPTokenExpiresAt)
}

func TestRoutesPortalPage(t *testing.T) {
	t.Parallel()

	render := func(t *testing.T, routes []portal.Route, extra map[string]any) string {
		t.Helper()
		m := map[string]any{
			"routes":       routes,
			"runtimeFlags": map[string]bool{"routes_portal": true, "mcp": true},
		}
		maps.Copy(m, extra)
		bs, err := ui.RenderPage("Routes", "Routes Portal", m)
		require.NoError(t, err)
		assert.NotContains(t, string(bs), "ZgotmplZ")
		return string(bs)
	}

	t.Run("no routes", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, render(t, nil, nil), "No accessible routes found")
	})
	t.Run("routes", func(t *testing.T) {
		t.Parallel()
		body := render(t, []portal.Route{
			{ID: "1", Type: portal.RouteTypeHTTP, Name: "web", From: "https://web.example.com", LogoURL: "data:image/png;base64,AA=="},
			{ID: "2", Type: portal.RouteTypeTCP, Name: "db", From: "tcp+https://db.example.com:5432", ConnectCommand: "pomerium-cli tcp db.example.com:5432"},
		}, nil)
		assert.Contains(t, body, `<a class="card" href="https://web.example.com" target="_blank">`)
		assert.Contains(t, body, `src="data:image/png;base64,AA=="`)
		assert.Contains(t, body, `data-copy="pomerium-cli tcp db.example.com:5432"`)
		assert.Contains(t, body, "HTTP Routes")
		assert.Contains(t, body, "TCP Routes")
		assert.NotContains(t, body, "UDP Routes")
		assert.NotContains(t, body, "MCP Servers")
	})
	t.Run("mcp", func(t *testing.T) {
		t.Parallel()
		route := portal.Route{
			ID: "1", Type: portal.RouteTypeMCP, Name: "mcp", From: "https://mcp.example.com",
			MCPConnectURL: "https://mcp.example.com/.pomerium/mcp/connect?redirect_url=x",
		}
		body := render(t, []portal.Route{route}, nil)
		assert.Contains(t, body, "Not Connected")
		assert.Contains(t, body, `href="https://mcp.example.com/.pomerium/mcp/connect?redirect_url=x"`)
		assert.NotContains(t, body, `data-mcp-action="disconnect"`)

		route.MCPConnected = true
		route.MCPTokenExpiresAt = time.Now().Add(-90 * time.Minute)
		body = render(t, []portal.Route{route}, nil)
		assert.Contains(t, body, "Expired")
		assert.Contains(t, body, "Access token: expired 1h ago")
		assert.Contains(t, body, `class="error">Refresh token: not available`)
		assert.Contains(t, body, `data-mcp-action="disconnect"`)
		assert.NotContains(t, body, `data-mcp-action="refresh"`, "should not offer refresh without a refresh token")

		route.MCPTokenExpiresAt = time.Time{}
		route.MCPRefreshTokenAvailable = true
		body = render(t, []portal.Route{route}, nil)
		assert.Contains(t, body, " Connected")
		assert.Contains(t, body, "Access token: no expiry")
		assert.Contains(t, body, `data-mcp-action="refresh"`)

		body = render(t, []portal.Route{route}, map[string]any{"runtimeFlags": map[string]bool{"mcp": false}})
		assert.NotContains(t, body, "MCP Servers")
	})
}

func TestProxy_routesPortalHTML_connectError(t *testing.T) {
	t.Parallel()

	cfg := config.New(config.NewDefaultOptions())
	proxy, err := New(t.Context(), cfg)
	require.NoError(t, err)

	r := httptest.NewRequest(http.MethodGet, "/.pomerium/routes?connect_error=%3Cb%3Efailed", nil)
	w := httptest.NewRecorder()
	require.NoError(t, proxy.routesPortalHTML(w, r))
	assert.Contains(t, w.Body.String(), "Connection failed: &lt;b&gt;failed")
}
