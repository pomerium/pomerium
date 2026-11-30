/**
 * Load Balancing Tests
 *
 * Priority: P2
 * Validates: load_balancing_policy across a route with three upstreams
 *
 * Routes (pomerium/config.yaml), each to httpdetails-1, -2 and -3:
 * - /round-robin  ROUND_ROBIN
 * - /ring-hash    RING_HASH
 * - /maglev       MAGLEV
 */

import { test, expect, Page } from "@playwright/test";
import { login } from "../../helpers/authn-flow.js";
import { expectHttpDetails } from "../../helpers/httpdetails.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

const requestCount = 100;

/** Sign in, then count which backend served each of `requestCount` requests. */
async function getDistribution(page: Page, path: string): Promise<Map<string, number>> {
  const url = `${urls.httpdetails}${path}`;
  await login(page, { user: testUsers.alice, targetUrl: url });

  const distribution = new Map<string, number>();
  for (let i = 0; i < requestCount; i++) {
    const details = await expectHttpDetails(await page.request.get(url));
    const backend = details.os.hostname;
    distribution.set(backend, (distribution.get(backend) ?? 0) + 1);
  }
  return distribution;
}

function standardDeviation(xs: number[]): number {
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  return Math.sqrt(xs.reduce((sum, x) => sum + (x - mean) ** 2, 0) / xs.length);
}

test.describe("Load balancing", () => {
  test("round robin should spread requests evenly", async ({ page }) => {
    const distribution = await getDistribution(page, "/round-robin");
    const counts = [...distribution.values()];
    expect(distribution.size, `got ${JSON.stringify([...distribution])}`).toBe(3);
    expect(
      standardDeviation(counts),
      `should distribute requests evenly, got ${JSON.stringify([...distribution])}`
    ).toBeLessThan(10);
  });

  for (const path of ["/ring-hash", "/maglev"]) {
    test(`${path.slice(1)} should send one client to one backend`, async ({ page }) => {
      const distribution = await getDistribution(page, path);
      expect(
        distribution.size,
        `should use a single backend, got ${JSON.stringify([...distribution])}`
      ).toBe(1);
    });
  }
});
