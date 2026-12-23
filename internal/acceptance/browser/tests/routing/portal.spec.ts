import { test, expect } from "../../fixtures/test.js";
import { expectForbiddenByPomerium, fetchJson } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

for (const { user, listed } of [
  { user: testUsers.alice, listed: ["Home", "News", "Payroll", "Archive"] },
  { user: testUsers.bob, listed: ["Home", "Archive"] },
]) {
  test(`the portal lists the applications of ${user.username}`, async ({ signIn }) => {
    const page = await signIn(user, urls.sessionHome);

    await page.goto(`${urls.sessionHome}/.pomerium/routes`);
    await expect(page.locator('a[href^="https://session-"]')).toHaveText(listed);

    const { body } = await fetchJson(page, "/.pomerium/api/v1/routes");
    expect(body.routes.map((route: { name: string }) => route.name)).toEqual(listed);
  });
}

test("the portal is a guide, and the policy decides access", async ({ signIn }) => {
  const page = await signIn(testUsers.charlie, urls.sessionHome);
  await page.goto(`${urls.sessionHome}/.pomerium/routes`);
  await expect(page.getByRole("link", { name: "Archive" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Team" })).toHaveCount(0);

  expectForbiddenByPomerium(await page.goto(urls.sessionArchive));
  expect((await page.goto(urls.sessionTeam))!.status()).toBe(200);
});
