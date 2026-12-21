import { test, expect } from "../../fixtures/test.js";
import { receivedByApp } from "../../helpers/upstream.js";
import { urls } from "../../fixtures/test-data.js";

test("a public route merges adjacent slashes without asking for sign-in", async ({ page }) => {
  await page.goto(`${urls.app}/echo//foo//bar`);
  expect((await receivedByApp(page)).path).toBe("/echo/foo/bar");
});

for (const { name, path } of [
  { name: "escaped slash", path: "/echo/an%2Fexample" },
  { name: "escaped backslash", path: "/echo/an%5Cexample" },
]) {
  test(`a path with an ${name} is refused`, async ({ page }) => {
    expect((await page.goto(urls.app + path))!.status()).toBe(400);
  });
}

test("a header name with an underscore is refused", async ({ request }) => {
  const response = await request.get(`${urls.app}/echo/header`, {
    headers: { Bad_Header: "1" },
  });
  expect(response.status()).toBe(400);
});
