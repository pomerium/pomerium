import { randomUUID } from "crypto";
import { Page } from "@playwright/test";
import { test, expect } from "../../fixtures/test.js";
import { requestsSeenByApps } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

/** Call the API from the current page with cookies and a header that forces a preflight. */
function callApi(page: Page, url: string): Promise<number | "blocked by the browser"> {
  return page.evaluate(
    (url) =>
      fetch(url, { credentials: "include", headers: { "X-Custom-Header": "1" } }).then(
        (response) => response.status,
        () => "blocked by the browser" as const
      ),
    url
  );
}

test("one sign-in at a dashboard also opens the API it calls on another host", async ({
  page: signedOut,
  signIn,
  request,
}) => {
  const id = randomUUID();
  await signedOut.goto(urls.routes);
  expect(await callApi(signedOut, `${urls.api}/signed-out/${id}`)).toBe("blocked by the browser");

  const page = await signIn(testUsers.charlie, urls.dashboard);
  expect(await callApi(page, `${urls.api}/orders/${id}`)).toBe(200);
  expect(await callApi(page, `${urls.api}/no-preflight/${id}`)).toBe("blocked by the browser");

  expect(await requestsSeenByApps(request, id)).toEqual([
    `OPTIONS echo/signed-out/${id}`,
    `OPTIONS echo/orders/${id}`,
    `GET echo/orders/${id}`,
  ]);
});
