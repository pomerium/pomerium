import { test, expect } from "../../fixtures/test.js";
import { expectLoginPage } from "../../helpers/authn-flow.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

test("the portal and its API need sign-in", async ({ page }) => {
  for (const path of ["/.pomerium/routes", "/.pomerium/api/v1/routes"]) {
    await page.goto(urls.app + path);
    await expectLoginPage(page);
  }
});

test("a signed-in person sees their details, and the JWT endpoint is off by default", async ({
  signIn,
}) => {
  // This application never receives the email, so only Pomerium can show it
  const page = await signIn(testUsers.alice, urls.dashboard);

  await page.goto(`${urls.dashboard}/.pomerium/`);
  await expect(page.getByText(testUsers.alice.email).first()).toBeVisible();
  expect((await page.goto(`${urls.dashboard}/.pomerium/jwt`))!.status()).toBe(404);
});
