import { randomUUID } from "crypto";
import { Page } from "@playwright/test";
import { test, expect } from "../../fixtures/test.js";
import { expectLoginPage, login, recordKeycloakRequests } from "../../helpers/authn-flow.js";
import {
  expectForbiddenByPomerium,
  receivedByApp,
  requestsSeenByApps,
} from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

/** Sign out from the account menu that Pomerium serves on every application host. */
async function signOut(page: Page, appUrl: string) {
  await page.goto(`${appUrl}/.pomerium/`);
  await page.getByRole("banner").getByRole("button").click();
  await page.getByRole("menuitem", { name: "Logout" }).click();
  await expect(page.getByRole("alert")).toHaveText("User has been logged out.");
}

test("one sign-in opens a second application without returning to Keycloak", async ({ signIn }) => {
  const page = await signIn(testUsers.alice, urls.reports);
  const keycloakRequests = recordKeycloakRequests(page);

  await page.goto(urls.finance);

  expect(keycloakRequests).toEqual([]);
  expect(await receivedByApp(page)).toMatchObject({
    app: "finance",
    identity: { verified: true, claims: { email: testUsers.alice.email } },
  });
});

test("signing out of one application ends access to all of them", async ({
  signIn,
  newContext,
  request,
}) => {
  const id = randomUUID();
  const page = await signIn(testUsers.alice, urls.reports);
  await page.goto(urls.finance);
  const otherBrowser = await signIn(testUsers.alice, urls.reports);

  // Without the Keycloak cookies, only a live Pomerium session can let the copy in
  const copied = await newContext({ storageState: await page.context().storageState() });
  await copied.clearCookies({ domain: new URL(urls.keycloak).hostname });
  const copy = await copied.newPage();
  await copy.goto(`${urls.finance}/before/${id}`);

  await signOut(page, urls.reports);

  // Nobody opened urls.app before, so it has no cookie and must start a new sign-in
  for (const tab of [page, copy]) {
    for (const app of [urls.reports, urls.finance, urls.app]) {
      await tab.goto(`${app}/after/${id}`);
      await expectLoginPage(tab);
    }
  }
  // A redirect would mean that this browser had to sign in again
  const arrival = await otherBrowser.goto(`${urls.reports}/other-browser/${id}`);
  expect(arrival!.request().redirectedFrom()).toBeNull();

  expect(await requestsSeenByApps(request, id)).toEqual([
    `GET finance/before/${id}`,
    `GET reports/other-browser/${id}`,
  ]);
});

test("the next person to sign in gets their own identity and access", async ({ signIn }) => {
  const page = await signIn(testUsers.alice, urls.finance);
  await signOut(page, urls.finance);

  await page.goto(`${urls.finance}/.pomerium/`);
  await expect(page.getByText("User Details Not Available")).toBeVisible();
  expect(await page.content()).not.toContain(testUsers.alice.email);

  await login(page, testUsers.charlie, urls.reports);

  expect((await receivedByApp(page)).identity?.claims?.email).toBe(testUsers.charlie.email);
  expectForbiddenByPomerium(await page.goto(urls.finance));
});

test("an unsigned sign-out link asks before it ends the session", async ({ signIn }) => {
  const page = await signIn(testUsers.alice, urls.reports);

  await page.goto(`${urls.authenticate}/.pomerium/sign_out`);
  await expect(page.getByText("Are you sure you want to logout?")).toBeVisible();
  const arrival = await page.goto(urls.reports);
  expect(arrival!.status()).toBe(200);
  expect(arrival!.request().redirectedFrom()).toBeNull();

  await page.goto(`${urls.authenticate}/.pomerium/sign_out`);
  await page.getByRole("button", { name: "Logout" }).click();
  await expect(page.getByRole("alert")).toHaveText("User has been logged out.");
  await page.goto(urls.reports);
  await expectLoginPage(page);
});
