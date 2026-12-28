import { test, expect } from "../../fixtures/test.js";
import { receivedByApp } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

test("Pomerium cookies are host-only, protected, and hidden from applications", async ({
  signIn,
}) => {
  const page = await signIn(testUsers.charlie, urls.reports);
  const cookies = (await page.context().cookies([urls.reports, urls.authenticate]))
    .map(({ value, expires, ...cookie }) => cookie)
    .sort((a, b) => a.name.localeCompare(b.name));
  const protectedCookie = { path: "/", httpOnly: true, secure: true, sameSite: "Lax" };

  expect(cookies).toEqual([
    { name: "_pomerium", domain: "reports.localhost.pomerium.io", ...protectedCookie },
    {
      name: "_pomerium_authenticate",
      domain: "authenticate.localhost.pomerium.io",
      ...protectedCookie,
    },
    { name: "_pomerium_csrf", domain: "authenticate.localhost.pomerium.io", ...protectedCookie },
  ]);

  await page.context().addCookies([{ name: "theme", value: "dark", url: urls.reports }]);
  await page.reload();
  expect((await receivedByApp(page)).cookies).toEqual(["theme"]);
});
