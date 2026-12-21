/**
 * Browser end-to-end check for downstream mTLS + Keycloak login.
 * Error cases (missing/untrusted cert -> 495) and control-plane exemptions
 * are covered by error-handling.spec.ts and enforcement.spec.ts.
 */

import { test, expect } from "@playwright/test";
import { fetchVerifyJson } from "../helpers/api.js";
import { newContextWithCert } from "../helpers/mtls.js";
import { signInOnMtlsRoute } from "../helpers/login.js";
import { gotoStable } from "../helpers/nav.js";
import { startPomerium, type StartedPomerium } from "../setup/containers.js";
import { baseConfigFile } from "../setup/pomerium-config.js";
import { MTLS_URL } from "../setup/constants.js";

let pomerium: StartedPomerium;

test.beforeAll(async () => {
  pomerium = await startPomerium({ configFile: baseConfigFile() });
});

test.afterAll(async () => {
  await pomerium?.stop();
});

test("valid client cert + Keycloak login reaches the upstream", async ({ browser }) => {
  const context = await newContextWithCert(browser, "valid", MTLS_URL);
  try {
    const page = await context.newPage();
    await signInOnMtlsRoute(page);

    const response = await gotoStable(page, MTLS_URL, { waitUntil: "domcontentloaded" });
    expect(response).not.toBeNull();
    expect(response!.status()).toBe(200);

    const json = await fetchVerifyJson(page.request, MTLS_URL);
    expect(json.headers["x-pomerium-claim-email"]).toContain("alice@company.com");
  } finally {
    await context.close();
  }
});
