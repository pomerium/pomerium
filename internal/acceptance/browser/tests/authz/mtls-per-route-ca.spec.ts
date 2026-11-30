/**
 * Per-Route Client CA Tests
 *
 * Priority: P1
 * Validates: tls_downstream_client_ca_file set per route, with two routes on
 * the same host trusting different CAs
 *
 * Routes (pomerium/config.yaml), both requiring an authenticated user:
 * - mtls-overlap.localhost.pomerium.io/ca1  trusts the root CA
 * - mtls-overlap.localhost.pomerium.io/ca2  trusts the second CA
 *
 * The client certificate is checked before authentication: a request with
 * the wrong certificate gets a 495 error page, not a login redirect.
 */

import { test, expect, Browser, BrowserContext } from "@playwright/test";
import { login } from "../../helpers/authn-flow.js";
import { createMTLSContext, ClientCertType } from "../../helpers/mtls.js";
import {
  expectHttpDetails,
  statusInvalidClientCertificate,
} from "../../helpers/httpdetails.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

const ca1Url = `${urls.mtlsOverlap}/ca1`;
const ca2Url = `${urls.mtlsOverlap}/ca2`;

async function withContext(
  browser: Browser,
  certType: ClientCertType | null,
  fn: (context: BrowserContext) => Promise<void>
): Promise<void> {
  const context = certType
    ? await createMTLSContext(browser, certType, urls.mtlsOverlap)
    : await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    await fn(context);
  } finally {
    await context.close();
  }
}

/** Expect the 495 error page without following any redirect. */
async function expectCertificateRejected(context: BrowserContext, url: string): Promise<void> {
  const response = await context.request.get(url, { maxRedirects: 0 });
  expect(response.status(), `${url} should reject the client certificate`).toBe(
    statusInvalidClientCertificate
  );
}

/** Sign in through the route and expect the upstream to answer for its path. */
async function expectAccessAfterLogin(context: BrowserContext, url: string): Promise<void> {
  const page = await context.newPage();
  await login(page, { user: testUsers.alice, targetUrl: url });
  const details = await expectHttpDetails(await page.request.get(url));
  expect(details.path).toBe(new URL(url).pathname);
}

test.describe("Per-route client CAs", () => {
  test("certificate from the root CA should work only on /ca1", async ({ browser }) => {
    await withContext(browser, "valid", async (context) => {
      await expectAccessAfterLogin(context, ca1Url);
      // Still refused on /ca2 while signed in.
      await expectCertificateRejected(context, ca2Url);
    });
  });

  test("certificate from the second CA should work only on /ca2", async ({ browser }) => {
    await withContext(browser, "ca2", async (context) => {
      // Refused on /ca1 before any login.
      await expectCertificateRejected(context, ca1Url);
      await expectAccessAfterLogin(context, ca2Url);
    });
  });

  test("no certificate should be refused on both routes", async ({ browser }) => {
    await withContext(browser, null, async (context) => {
      await expectCertificateRejected(context, ca1Url);
      await expectCertificateRejected(context, ca2Url);
    });
  });
});
