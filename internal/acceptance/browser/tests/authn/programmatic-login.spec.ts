/**
 * Programmatic Login Tests
 *
 * Priority: P1
 * Validates: the full programmatic (API) login flow, and that its JWT is
 * subject to the route's policy
 *
 * Flow: GET /.pomerium/api/v1/login?pomerium_redirect_uri=<callback> returns
 * a sign-in URL; signing in there ends at <callback>?pomerium_jwt=<jwt>; the
 * client then sends `Authorization: Pomerium <jwt>`.
 */

import { test, expect, Page, APIRequestContext } from "@playwright/test";
import http from "http";
import { AddressInfo } from "net";
import { submitLoginForm, waitForLoginPage } from "../../helpers/authn-flow.js";
import { testUsers, TestUser } from "../../fixtures/users.js";
import { urls, paths, testRoutes } from "../../fixtures/test-data.js";

const routeUrl = `${urls.app}${testRoutes.byDomain}`;
const browserAccept =
  "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";

/**
 * Serve the redirect target on a loopback port, as a CLI client would, and
 * resolve with the pomerium_jwt it receives.
 */
async function startCallbackServer(): Promise<{
  url: string;
  jwt: Promise<string>;
  close: () => void;
}> {
  let resolveJWT: (jwt: string) => void;
  const jwt = new Promise<string>((resolve) => (resolveJWT = resolve));
  const server = http.createServer((req, res) => {
    const value = new URL(req.url ?? "/", "http://127.0.0.1").searchParams.get("pomerium_jwt");
    if (value) {
      resolveJWT(value);
    }
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/callback`,
    jwt,
    close: () => server.close(),
  };
}

async function programmaticLogin(
  page: Page,
  request: APIRequestContext,
  user: TestUser
): Promise<string> {
  const callback = await startCallbackServer();
  try {
    return await signInForJWT(page, request, user, callback.url, callback.jwt);
  } finally {
    callback.close();
  }
}

async function signInForJWT(
  page: Page,
  request: APIRequestContext,
  user: TestUser,
  callbackUrl: string,
  jwt: Promise<string>
): Promise<string> {
  const loginApi = new URL(`${urls.app}${paths.apiLogin}`);
  loginApi.searchParams.set("pomerium_redirect_uri", callbackUrl);
  const loginResponse = await request.get(loginApi.toString(), {
    headers: { Accept: "application/json" },
  });
  expect(loginResponse.status()).toBe(200);
  const signInUrl = (await loginResponse.text()).trim();
  expect(() => new URL(signInUrl), `not a URL: ${signInUrl}`).not.toThrow();

  await page.goto(signInUrl);
  await waitForLoginPage(page);
  await submitLoginForm(page, user);
  await page.waitForURL((url) => url.toString().startsWith(callbackUrl));
  return jwt;
}

test.describe("Programmatic login", () => {
  // `request` carries no cookies, so only the Authorization header can
  // grant access.
  test("JWT should grant access when the policy allows the user", async ({ page, request }) => {
    const jwt = await programmaticLogin(page, request, testUsers.alice);

    const withoutJWT = await request.get(routeUrl, { maxRedirects: 0 });
    expect(withoutJWT.status(), "no credentials should mean a sign-in redirect").toBe(302);

    const response = await request.get(routeUrl, {
      headers: { Authorization: `Pomerium ${jwt}` },
      maxRedirects: 0,
    });
    expect(response.status()).toBe(200);
  });

  test("JWT should be denied when the policy does not allow the user", async ({
    page,
    request,
  }) => {
    // bob@example.com is outside the company.com domain policy.
    const jwt = await programmaticLogin(page, request, testUsers.bob);

    const response = await request.get(routeUrl, {
      headers: { Authorization: `Pomerium ${jwt}`, Accept: browserAccept },
      maxRedirects: 0,
    });
    expect(response.status()).toBe(403);
    expect(response.headers()["content-type"]).toContain("text/html");
  });
});
