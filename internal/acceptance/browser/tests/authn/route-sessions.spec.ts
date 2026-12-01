/**
 * Route Session Tests
 *
 * Priority: P1
 * Validates: how sessions are shared between routes on different hosts under
 * the stateful and stateless authenticate flows
 *
 * The flow comes from AUTHENTICATE_FLOW (set by the Makefile, which also
 * passes it to Pomerium as DEBUG_FORCE_AUTHENTICATE_FLOW).
 */

import { test, expect, BrowserContext } from "@playwright/test";
import { login } from "../../helpers/authn-flow.js";
import { testUsers } from "../../fixtures/users.js";
import { urls, cookieNames } from "../../fixtures/test-data.js";

const authenticateFlow = process.env.AUTHENTICATE_FLOW || "stateful";

/** Decode the claims of the session cookie set for `url`. */
async function sessionClaims(
  context: BrowserContext,
  url: string
): Promise<Record<string, unknown>> {
  const cookies = await context.cookies(url);
  const session = cookies.find((c) => c.name === cookieNames.session);
  expect(session, `no ${cookieNames.session} cookie for ${url}`).toBeTruthy();
  const parts = session!.value.split(".");
  expect(parts, "session cookie should be a JWT").toHaveLength(3);
  return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"));
}

test.describe(`Route sessions (${authenticateFlow} flow)`, () => {
  test("signing in once should give access to routes on other hosts", async ({
    page,
    context,
  }) => {
    // alice is in the admins group, which the admin host requires.
    await login(page, { user: testUsers.alice, targetUrl: `${urls.app}/` });

    // No second login: under the stateless flow this still redirects through
    // the authenticate service, but without prompting at the IdP.
    const response = await page.goto(`${urls.admin}/`);
    expect(response?.status()).toBe(200);
    expect(new URL(page.url()).origin).toBe(urls.admin);

    const appClaims = await sessionClaims(context, urls.app);
    const adminClaims = await sessionClaims(context, urls.admin);

    if (authenticateFlow === "stateless") {
      // Each route gets a session of its own.
      expect(adminClaims.jti).not.toEqual(appClaims.jti);
    } else {
      // Both routes share one session.
      expect(adminClaims.jti).toEqual(appClaims.jti);

      // The authenticate host keeps only its own session and CSRF cookies; no
      // identity profile cookies.
      const authenticateCookies = (await context.cookies(urls.authenticate)).map((c) => c.name);
      expect(authenticateCookies.sort()).toEqual(["_pomerium_authenticate", "_pomerium_csrf"]);
    }
  });
});
