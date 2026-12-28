import { test, expect } from "../../fixtures/test.js";
import { expectLoginPage, login, recordKeycloakRequests } from "../../helpers/authn-flow.js";
import { keycloakAdmin, updateKeycloakUser } from "../../helpers/keycloak.js";
import { fetchJson, receivedByApp } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

/** Must match cookie_expire in pomerium/session.yaml. */
const sessionLifetime = 20_000;

test("a session ends on time although it is in use and the cookie is kept", async ({ signIn }) => {
  const page = await signIn(testUsers.charlie, urls.sessionHome);
  const signedInAt = Date.now();
  // Keep the cookie in the browser, so that only Pomerium can end the session
  const cookies = await page.context().cookies(urls.sessionHome);
  await page.context().addCookies(cookies.map((cookie) => ({ ...cookie, expires: -1 })));

  await expect
    .poll(async () => (await fetchJson(page)).status, { timeout: sessionLifetime + 10_000 })
    .toBe(401);
  expect(Date.now() - signedInAt).toBeGreaterThan(sessionLifetime - 3_000);

  await login(page, testUsers.charlie, `${urls.sessionHome}/after-expiry`);
});

test("a shared cookie domain opens a sibling application without a redirect", async ({ page }) => {
  await page.goto(urls.sessionNews);
  await expectLoginPage(page);
  await login(page, testUsers.charlie, urls.sessionHome);

  const cookies = await page.context().cookies(urls.sessionHome);
  expect(cookies.map(({ name }) => name)).toContain("_short_session");
  const arrival = await page.goto(urls.sessionNews);
  expect(arrival!.status()).toBe(200);
  expect(arrival!.request().redirectedFrom()).toBeNull();
});

test("removal from one of two groups ends access in the same session", async ({
  newPerson,
  signIn,
  request,
}) => {
  const person = await newPerson(["/engineering", "/admins"]);
  const page = await signIn(person, urls.reports);
  const keycloakRequests = recordKeycloakRequests(page);

  // The person stays in admins
  await updateKeycloakUser(request, person.id, { attributes: { department: ["research"] } });
  const groups = await keycloakAdmin(request, "GET", `/users/${person.id}/groups?search=engineering`);
  const [{ id }] = await groups.json();
  await keycloakAdmin(request, "DELETE", `/users/${person.id}/groups/${id}`);

  await expect.poll(async () => (await fetchJson(page)).status, { timeout: 30_000 }).toBe(403);
  await page.goto(`${urls.app}/open`);
  expect((await receivedByApp(page)).headers["x-pomerium-claim-department"]).toBe("research");
  expect(keycloakRequests).toEqual([]);
});

test("access ends when the identity provider refuses a refresh, and returns after sign-in", async ({
  newPerson,
  signIn,
  request,
}) => {
  const person = await newPerson();
  const page = await signIn(person, urls.reports);

  await updateKeycloakUser(request, person.id, { enabled: false });
  await expect.poll(async () => (await fetchJson(page)).status, { timeout: 30_000 }).toBe(401);
  await page.goto(urls.reports);
  await expectLoginPage(page);

  await updateKeycloakUser(request, person.id, { enabled: true });
  await login(page, person, urls.reports);
  expect((await receivedByApp(page)).identity?.claims?.email).toBe(person.email);
});
