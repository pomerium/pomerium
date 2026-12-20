import { randomUUID } from "crypto";
import { test, expect } from "../../fixtures/test.js";
import { expectLoginPage, login, recordKeycloakRequests } from "../../helpers/authn-flow.js";
import { keycloakAdmin, updateKeycloakUser } from "../../helpers/keycloak.js";
import {
  expectForbiddenByPomerium,
  expectWithin,
  fetchJson,
  receivedByApp,
  requestsSeenByApps,
} from "../../helpers/upstream.js";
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

  await expectWithin(
    async () => (await fetchJson(page)).status,
    401,
    sessionLifetime + 10_000,
    "session did not expire on time",
    signedInAt
  );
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
  const id = randomUUID();
  const person = await newPerson(["/engineering", "/admins"]);
  const page = await signIn(person, urls.reports);
  const keycloakRequests = recordKeycloakRequests(page);

  // Prove original access and initial identity before mutating Keycloak
  const initial = await receivedByApp(page);
  expect(initial).toMatchObject({
    app: "reports",
    headers: { "x-pomerium-claim-department": "engineering" },
    identity: { verified: true, claims: { email: person.email } },
  });
  expect(initial.identity?.claims?.groups).toEqual(
    expect.arrayContaining(["engineering", "admins"])
  );

  // Remove engineering (leaving admins) and change department in Keycloak
  await updateKeycloakUser(request, person.id, { attributes: { department: ["research"] } });
  const groups = await keycloakAdmin(request, "GET", `/users/${person.id}/groups?search=engineering`);
  const [{ id: groupID }] = await groups.json();
  await keycloakAdmin(request, "DELETE", `/users/${person.id}/groups/${groupID}`);
  const changedAt = Date.now();

  // Policy denial (403, not 401/login) must apply to reports without re-login
  await expectWithin(
    async () => (await fetchJson(page)).status,
    403,
    30_000,
    "reports still allowed after group removal",
    changedAt
  );
  expectForbiddenByPomerium(await page.goto(`${urls.reports}/denied/${id}`));

  // Finance (admins) remains accessible in the same session and sees the updated claims
  expect((await page.goto(`${urls.finance}/still-allowed/${id}`))!.status()).toBe(200);
  expect(await receivedByApp(page)).toMatchObject({
    app: "finance",
    path: `/still-allowed/${id}`,
    headers: { "x-pomerium-claim-department": "research" },
    identity: { verified: true, claims: { email: person.email, groups: ["admins"] } },
  });
  expect(keycloakRequests).toEqual([]);
  expect(await requestsSeenByApps(request, id)).toEqual([`GET finance/still-allowed/${id}`]);
});

test("access ends when the identity provider refuses a refresh, and returns after sign-in", async ({
  newPerson,
  signIn,
  request,
}) => {
  const id = randomUUID();
  const person = await newPerson();
  // /anonymous sets pass_identity_headers: false, so the route forwards no token or identity
  const route = `${urls.reports}/anonymous`;
  const page = await signIn(person, route);
  const initial = await receivedByApp(page);
  expect(initial).toMatchObject({
    app: "reports",
    identity: { verified: false, reason: "missing assertion" },
  });
  expect(initial.headers).not.toHaveProperty("x-pomerium-claim-email");

  await updateKeycloakUser(request, person.id, { enabled: false });
  const disabledAt = Date.now();
  await expectWithin(
    async () => (await fetchJson(page)).status,
    401,
    30_000,
    "session still active after IdP refusal",
    disabledAt
  );
  await page.goto(`${route}/refused/${id}`);
  await expectLoginPage(page);

  await updateKeycloakUser(request, person.id, { enabled: true });
  await login(page, person, `${route}/recovered/${id}`);
  expect(await receivedByApp(page)).toMatchObject({
    app: "reports",
    path: `/anonymous/recovered/${id}`,
  });
  expect(await requestsSeenByApps(request, id)).toEqual([`GET reports/anonymous/recovered/${id}`]);
});
