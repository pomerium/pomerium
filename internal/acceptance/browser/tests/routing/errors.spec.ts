import { randomUUID } from "crypto";
import { test, expect } from "../../fixtures/test.js";
import { expectForbiddenByPomerium, fetchJson, requestsSeenByApps } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

const uuid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

test("a denial shows the reason and the fix only where the route allows it", async ({ signIn }) => {
  const reason = "Finance is limited to administrators.";
  const fix = "Ask the finance team for access.";
  const page = await signIn(testUsers.charlie, urls.reports);

  expectForbiddenByPomerium(await page.goto(`${urls.finance}/explained`));
  await expect(page.getByRole("cell", { name: reason })).toBeVisible();
  await expect(page.getByRole("cell", { name: fix })).toBeVisible();

  expectForbiddenByPomerium(await page.goto(urls.finance));
  await expect(page.getByRole("alert")).toContainText("403 Forbidden");
  await expect(page.getByText(/Request ID/i)).toContainText(/[0-9a-f]{8}-[0-9a-f]{4}/);
  const source = await page.content();
  expect(source).not.toContain(reason);
  expect(source).not.toContain(fix);
  expect(await fetchJson(page)).toEqual({
    status: 403,
    body: { error: "Forbidden", request_id: expect.stringMatching(uuid) },
  });
});

test("the bare domain of a wildcard has no route and gets 404", async ({ page }) => {
  expect((await page.goto("https://wild.localhost.pomerium.io:8443/"))!.status()).toBe(404);
  await expect(page.getByRole("alert")).toContainText("404");
});

test("people get 503 until it returns", { tag: "@serial" }, async ({ page, request }) => {
  const id = randomUUID();
  const url = `${urls.routes}/outage/${id}`;
  expect((await page.goto(`${url}/before`))!.status()).toBe(200);

  try {
    await request.put(urls.outage, { failOnStatusCode: true });
    expect((await page.goto(`${url}/during`))!.status()).toBe(503);
    await expect(page.getByRole("alert")).toContainText("503");
    expect(await fetchJson(page)).toMatchObject({
      status: 503,
      body: { requestId: expect.stringMatching(uuid), status: "503" },
    });
  } finally {
    await request.delete(urls.outage, { failOnStatusCode: true });
  }

  expect((await page.goto(`${url}/after`))!.status()).toBe(200);
  expect(await requestsSeenByApps(request, id)).toEqual([
    `GET outage/outage/${id}/before`,
    `GET outage/outage/${id}/after`,
  ]);
});
