import { expect, Page } from "@playwright/test";
import { TestUser } from "../fixtures/users.js";
import { urls } from "../fixtures/test-data.js";

/** Origin and path of the current page, without the query, which can carry sign-in state. */
export function landedOn(page: Page): string {
  return withoutQuery(page.url());
}

function withoutQuery(url: string): string {
  const { origin, pathname } = new URL(url);
  return origin + pathname;
}

/** Record every request that goes to Keycloak from now on. */
export function recordKeycloakRequests(page: Page): string[] {
  const requests: string[] = [];
  page.on("request", (request) => {
    if (request.url().startsWith(urls.keycloak)) requests.push(withoutQuery(request.url()));
  });
  return requests;
}

/** Open targetUrl, sign in through Keycloak, and arrive at an application that answers 200. */
export async function login(page: Page, user: TestUser, targetUrl = urls.app) {
  await page.goto(targetUrl);
  await expectLoginPage(page);

  const { host } = new URL(targetUrl);
  const [arrival] = await Promise.all([
    page.waitForResponse(
      (response) =>
        response.request().isNavigationRequest() &&
        new URL(response.url()).host === host &&
        Math.floor(response.status() / 100) !== 3
    ),
    submitLoginForm(page, user),
  ]);
  expect(arrival.status()).toBe(200);
  await expect.poll(() => landedOn(page)).toBe(withoutQuery(targetUrl));
  await page.waitForLoadState();
}

/** Assert that the last navigation ended at the Keycloak sign-in form. Its error page has the same address. */
export async function expectLoginPage(page: Page) {
  expect(landedOn(page)).toBe(
    `${urls.keycloak}/realms/pomerium-e2e/protocol/openid-connect/auth`
  );
  await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
}

export async function submitLoginForm(page: Page, user: TestUser) {
  await page.getByLabel("Username or email").fill(user.email);
  await page.getByLabel("Password", { exact: true }).fill(user.password);
  await page.getByRole("button", { name: "Sign In" }).click();
}
