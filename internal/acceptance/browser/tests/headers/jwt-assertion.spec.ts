/**
 * JWT Assertion Header Tests
 *
 * Priority: P1
 * Validates: Pomerium identity claims and JWT assertion to upstream
 *
 * Test Matrix Reference:
 * | Headers | JWT assertion | default | allow authenticated_user | Upstream receives assertion | JWT decode matches claims |
 */

import { test, expect } from "@playwright/test";
import { login, clearAuthState } from "../../helpers/authn-flow.js";
import { testUsers } from "../../fixtures/users.js";
import { urls, testRoutes } from "../../fixtures/test-data.js";
import { expectHttpDetails } from "../../helpers/httpdetails.js";

/** The raw JSON text of a JWT's payload, without parsing it. */
function rawJWTPayload(jwt: string): string {
  const parts = jwt.split(".");
  expect(parts, "unexpected JWT format").toHaveLength(3);
  return Buffer.from(parts[1], "base64url").toString("utf-8");
}

test.describe("JWT Assertion Header", () => {
  test.beforeEach(async ({ page }) => {
    await clearAuthState(page);
  });

  test("claim headers should be passed to upstream", async ({ page }) => {
    const user = testUsers.alice;

    // Login
    await login(page, { user });

    // Navigate
    await page.goto(`${urls.app}${testRoutes.default}`, {
      waitUntil: "domcontentloaded",
    });

    // Get headers from verify app's /json endpoint
    const jsonResponse = await page.request.get(`${urls.app}/json`, {
      ignoreHTTPSErrors: true,
    });
    const jsonData = await jsonResponse.json();

    // Check claim headers are present
    expect(
      jsonData.headers?.["X-Pomerium-Claim-Email"],
      "Email claim header should be present"
    ).toBeDefined();

    expect(
      jsonData.headers?.["X-Pomerium-Claim-Groups"],
      "Groups claim header should be present"
    ).toBeDefined();

    expect(
      jsonData.headers?.["X-Pomerium-Claim-Department"],
      "Department claim header should be present"
    ).toBeDefined();

    const departmentHeader = jsonData.headers?.["X-Pomerium-Claim-Department"]?.[0];
    if (departmentHeader) {
      expect(
        departmentHeader,
        "Department claim header should match user attribute"
      ).toBe(user.department);
    }
  });

  test("JWT claims should be accessible via /.pomerium/user endpoint", async ({ page }) => {
    const user = testUsers.alice;

    // Login
    await login(page, { user });

    // Navigate to establish session
    await page.goto(`${urls.app}${testRoutes.default}`, {
      waitUntil: "domcontentloaded",
    });

    // Get user info from Pomerium's /.pomerium/user endpoint
    const userResponse = await page.request.get(`${urls.app}/.pomerium/user`, {
      ignoreHTTPSErrors: true,
    });

    expect(userResponse.ok(), "User endpoint should return OK").toBe(true);

    const userData = await userResponse.json();

    // Verify required claims are present
    expect(userData.email, "Should have email claim").toBe(user.email);
    expect(userData.sub, "Should have subject claim").toBeDefined();

    // Groups should be present and match
    expect(userData.groups).toEqual(["admins", "engineering"]);
  });

  test("identity claims should match claim headers", async ({ page }) => {
    const user = testUsers.alice;

    // Login
    await login(page, { user });

    // Navigate to route and get both user info and claim headers
    await page.goto(`${urls.app}${testRoutes.default}`, {
      waitUntil: "domcontentloaded",
    });

    // Get user info from Pomerium
    const userResponse = await page.request.get(`${urls.app}/.pomerium/user`, {
      ignoreHTTPSErrors: true,
    });
    const userData = await userResponse.json();

    // Get headers from verify app
    const jsonResponse = await page.request.get(`${urls.app}/json`, {
      ignoreHTTPSErrors: true,
    });
    const jsonData = await jsonResponse.json();

    // Email should match between user endpoint and claim header
    const emailHeader = jsonData.headers?.["X-Pomerium-Claim-Email"]?.[0];
    if (emailHeader && userData.email) {
      expect(userData.email, "User email should match claim header").toBe(emailHeader);
    }
  });

  test("assertion JWT should have integer timestamps and match /.pomerium/jwt", async ({
    page,
  }) => {
    // https://github.com/pomerium/pomerium/issues/4149 and #4210
    const routeUrl = `${urls.restrictedHttpdetails}/`;
    const routeHost = new URL(routeUrl).hostname;
    await login(page, { user: testUsers.alice, targetUrl: routeUrl });

    const details = await expectHttpDetails(await page.request.get(routeUrl));
    const headerJWT = details.headers["x-pomerium-jwt-assertion"];
    expect(headerJWT, "upstream should receive the JWT assertion header").toBeTruthy();

    // Check the raw JSON: a float or exponent (1.7e+09) would parse to the
    // same number, so the JSON text itself must be digits only.
    const rawPayload = rawJWTPayload(headerJWT);
    expect(rawPayload).toMatch(/"iat":\d+[,}]/);
    expect(rawPayload).toMatch(/"exp":\d+[,}]/);

    const fromHeader = JSON.parse(rawPayload);
    expect(fromHeader.iss).toBe(routeHost);
    expect(fromHeader.aud).toBe(routeHost);

    // The same JWT, apart from the per-issue claims, is available to
    // single-page apps from /.pomerium/jwt.
    const jwtResponse = await page.request.get(`${urls.restrictedHttpdetails}/.pomerium/jwt`);
    expect(jwtResponse.status()).toBe(200);
    const fromEndpoint = JSON.parse(rawJWTPayload((await jwtResponse.text()).trim()));

    for (const claims of [fromHeader, fromEndpoint]) {
      delete claims.iat;
      delete claims.exp;
      delete claims.jti;
    }
    expect(fromEndpoint).toEqual(fromHeader);
  });
});
