import { test, expect } from "../../fixtures/test.js";
import { expectLoginPage } from "../../helpers/authn-flow.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

test("internal endpoints need sign-in", async ({ page }) => {
  for (const path of [
    "/.pomerium/routes",
    "/.pomerium/api/v1/routes",
    "/.pomerium/user",
    "/.pomerium/jwt",
    "/.pomerium/webauthn",
  ]) {
    await page.goto(urls.app + path);
    await expectLoginPage(page);
  }
});

test("signed-out scripts can fetch JWKS and sign_out redirects to a signed authenticate URL", async ({
  request,
}) => {
  const jwks = await request.get(`${urls.app}/.well-known/pomerium/jwks.json`);
  expect(jwks.status()).toBe(200);
  expect((await jwks.json()).keys.length).toBeGreaterThan(0);

  const signOut = await request.get(`${urls.app}/.pomerium/sign_out`, { maxRedirects: 0 });
  expect(signOut.status()).toBe(302);
  const location = new URL(signOut.headers()["location"]);
  expect(location.origin).toBe(urls.authenticate);
  expect(location.pathname).toBe("/.pomerium/sign_out");
  expect(location.searchParams.get("pomerium_signature")).toBeTruthy();
  expect(location.searchParams.get("pomerium_issued")).toBeTruthy();
  expect(location.searchParams.get("pomerium_expiry")).toBeTruthy();
});

test("a signed-in person sees their details, JWT is off by default, and unsigned WebAuthn is rejected", async ({
  signIn,
}) => {
  // This application never receives the email, so only Pomerium can show it
  const page = await signIn(testUsers.alice, urls.dashboard);

  await page.goto(`${urls.dashboard}/.pomerium/`);
  await expect(page.getByText(testUsers.alice.email).first()).toBeVisible();
  expect((await page.goto(`${urls.dashboard}/.pomerium/jwt`))!.status()).toBe(404);
  expect((await page.goto(`${urls.dashboard}/.pomerium/webauthn`))!.status()).toBeGreaterThanOrEqual(400);
});
