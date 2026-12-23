import { randomUUID } from "crypto";
import { test, expect } from "../../fixtures/test.js";
import {
  expectForbiddenByPomerium,
  receivedByApp,
  requestsSeenByApps,
} from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

test("a protected deep link returns the signed-in person to the intended page", async ({
  signIn,
}) => {
  // Pomerium sorts and re-encodes the query, so this one is already in that form
  const path = "/quarterly/q3?compare=q2+final&region=emea";
  const page = await signIn(testUsers.charlie, urls.reports + path);

  expect(await receivedByApp(page)).toMatchObject({
    app: "reports",
    path,
    identity: { verified: true, claims: { email: testUsers.charlie.email } },
  });
});

test("a person allowed into reports is stopped before finance", async ({ signIn, request }) => {
  const id = randomUUID();
  const page = await signIn(testUsers.charlie, `${urls.reports}/allowed/${id}`);
  expectForbiddenByPomerium(await page.goto(`${urls.finance}/denied/${id}`));

  await signIn(testUsers.alice, `${urls.finance}/allowed/${id}`);

  expect(await requestsSeenByApps(request, id)).toEqual([
    `GET reports/allowed/${id}`,
    `GET finance/allowed/${id}`,
  ]);
});
