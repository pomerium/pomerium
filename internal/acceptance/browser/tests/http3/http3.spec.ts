/**
 * HTTP/3 Tests
 *
 * Priority: P1
 * Validates: sign-in and proxying over HTTP/3 (QUIC)
 *
 * Runs only in the `http3` Playwright project, whose Chromium is forced onto
 * QUIC for the Pomerium origins (see playwright.config.ts). Every check also
 * asserts the response really came over h3, so a silent fallback to TCP
 * fails the test.
 *
 * Requests are made by the page (navigation and fetch), not page.request,
 * which would go through Node over TCP.
 */

import { test, expect, Page } from "@playwright/test";
import { login } from "../../helpers/authn-flow.js";
import { HttpDetails } from "../../helpers/httpdetails.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

interface FetchResult {
  status: number;
  body: string;
  protocol: string | undefined;
}

/** fetch() from the page, returning the protocol the response came over. */
async function fetchInPage(page: Page, path: string, headers: Record<string, string> = {}) {
  return page.evaluate(
    async ({ path, headers }): Promise<FetchResult> => {
      const url = new URL(path, location.href).href;
      const response = await fetch(url, { headers, cache: "no-store" });
      const body = await response.text();
      const entries = performance.getEntriesByName(url) as PerformanceResourceTiming[];
      return {
        status: response.status,
        body,
        protocol: entries[entries.length - 1]?.nextHopProtocol,
      };
    },
    { path, headers }
  );
}

/** The protocol of the page's current document. */
async function navigationProtocol(page: Page): Promise<string> {
  return page.evaluate(
    () =>
      (performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming)
        .nextHopProtocol
  );
}

test.describe("HTTP/3", () => {
  test("should sign in and proxy authenticated requests", async ({ page }) => {
    const routeUrl = `${urls.restrictedHttpdetails}/`;
    await login(page, { user: testUsers.alice, targetUrl: routeUrl });
    expect(page.url()).toBe(routeUrl);
    expect(await navigationProtocol(page)).toBe("h3");

    const restricted = await fetchInPage(page, "/");
    expect(restricted.protocol).toBe("h3");
    expect(restricted.status).toBe(200);
    const details = JSON.parse(restricted.body) as HttpDetails;
    expect(details.headers["x-pomerium-jwt-assertion"]).toBeTruthy();

    const jwt = await fetchInPage(page, "/.pomerium/jwt");
    expect(jwt.protocol).toBe("h3");
    expect(jwt.status).toBe(200);
    expect(jwt.body.split(".")).toHaveLength(3);
  });

  test("should apply request header and query settings", async ({ page }) => {
    await page.goto(`${urls.httpdetails}/`);
    expect(await navigationProtocol(page)).toBe("h3");

    const query = new URLSearchParams({ q1: "a&b&c", q2: "x?y?z" });
    const result = await fetchInPage(page, `/?${query.toString()}`, {
      "X-Custom-Request-Header-To-Remove": "foo",
    });
    expect(result.protocol).toBe("h3");
    expect(result.status).toBe(200);

    const details = JSON.parse(result.body) as HttpDetails;
    expect(details.query).toEqual({ q1: "a&b&c", q2: "x?y?z" });
    expect(details.headers["x-custom-request-header"]).toBe("custom-request-header-value");
    expect(details.headers).not.toHaveProperty("x-custom-request-header-to-remove");
  });

  test("should reach an https upstream addressed by IP", async ({ page }) => {
    const response = await page.goto(`${urls.httpdetailsIp}/`);
    expect(response?.status()).toBe(200);
    expect(await navigationProtocol(page)).toBe("h3");
    const details = (await response!.json()) as HttpDetails;
    expect(details.protocol).toBe("https");
  });

  test("should serve Pomerium endpoints", async ({ page }) => {
    const response = await page.goto(`${urls.app}/healthz`);
    expect(response?.status()).toBe(200);
    expect(await navigationProtocol(page)).toBe("h3");
  });
});
