/**
 * Upstream Request Tests
 *
 * Priority: P1
 * Validates: what reaches the upstream, and reaching an upstream by IP
 *
 * Routes (pomerium/config.yaml):
 * - httpdetails.localhost.pomerium.io: public catch-all to the echo upstream
 * - httpdetails-ip.localhost.pomerium.io: `to: https://10.213.0.50:8443`
 */

import { test, expect } from "@playwright/test";
import { urls } from "../../fixtures/test-data.js";
import { expectHttpDetails } from "../../helpers/httpdetails.js";

test.describe("Upstream requests", () => {
  test("should pass escaped query string values through unchanged", async ({ request }) => {
    const query = new URLSearchParams({ q1: "a&b&c", q2: "x?y?z" });
    const details = await expectHttpDetails(
      await request.get(`${urls.httpdetails}/?${query.toString()}`)
    );
    expect(details.query).toEqual({ q1: "a&b&c", q2: "x?y?z" });
  });

  test("should reach an https upstream addressed by IP", async ({ request }) => {
    const details = await expectHttpDetails(await request.get(`${urls.httpdetailsIp}/`));
    expect(details.protocol, "upstream should have been reached over https").toBe("https");
  });
});
