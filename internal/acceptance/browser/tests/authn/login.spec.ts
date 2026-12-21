import { randomUUID } from "crypto";
import { test, expect } from "../../fixtures/test.js";
import { expectLoginPage, submitLoginForm } from "../../helpers/authn-flow.js";
import { receivedByApp, requestsSeenByApps } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

test("declining consent keeps the person out until they accept", async ({
  page,
  newPerson,
  request,
}) => {
  const id = randomUUID();
  const user = await newPerson();

  await page.goto(`${urls.partner}/declined/${id}`);
  await submitLoginForm(page, user);
  await page.getByRole("button", { name: "No" }).click();
  await expect(page.getByRole("alert")).toContainText("401 Unauthorized");

  await page.goto(`${urls.partner}/accepted/${id}`);
  await submitLoginForm(page, user);
  await page.getByRole("button", { name: "Yes" }).click();
  expect((await receivedByApp(page)).headers["x-pomerium-claim-email"]).toBe(user.email);

  expect(await requestsSeenByApps(request, id)).toEqual([`GET echo/accepted/${id}`]);
});

test("sign-ins started in two tabs each reach their own page", async ({ context }) => {
  const paths = ["/first", "/second"];
  const tabs = await Promise.all(paths.map(() => context.newPage()));
  for (const [i, tab] of tabs.entries()) {
    await tab.goto(urls.reports + paths[i]);
    await expectLoginPage(tab);
    const params = new URL(tab.url()).searchParams;
    expect(params.get("code_challenge_method")).toBe("S256");
    expect(params.get("code_challenge")).toHaveLength(43);
  }

  for (const [i, tab] of tabs.entries()) {
    await submitLoginForm(tab, testUsers.charlie);
    expect(await receivedByApp(tab)).toMatchObject({
      app: "reports",
      path: paths[i],
      identity: { verified: true, claims: { email: testUsers.charlie.email } },
    });
  }
});

for (const { cookie, name } of [
  { cookie: "CSRF", name: /^_pomerium_csrf$/ },
  { cookie: "PKCE", name: /^_pomerium_pkce_/ },
]) {
  test(`a callback is rejected when its ${cookie} cookie is from another sign-in`, async ({
    page,
    newContext,
    request,
  }) => {
    const id = randomUUID();
    await page.goto(`${urls.reports}/rejected/${id}`);
    await expectLoginPage(page);

    const other = await newContext();
    await (await other.newPage()).goto(urls.reports);
    const [own, foreign] = await Promise.all(
      [page.context(), other].map(async (context) =>
        (await context.cookies()).find((c) => name.test(c.name))!
      )
    );
    await page.context().addCookies([{ ...own, value: foreign.value }]);

    await submitLoginForm(page, testUsers.charlie);
    await expect(page.getByRole("alert")).toContainText("400 Bad Request");

    // Keycloak has its own session by now, so this visit signs in without the form
    await page.goto(`${urls.reports}/recovered/${id}`);
    expect(await requestsSeenByApps(request, id)).toEqual([`GET reports/recovered/${id}`]);
  });
}
