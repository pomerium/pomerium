import { test, expect } from "../../fixtures/test.js";
import { receivedByApp } from "../../helpers/upstream.js";
import { urls } from "../../fixtures/test-data.js";

test("a public route merges adjacent slashes without asking for sign-in", async ({ page }) => {
  await page.goto(`${urls.app}/echo//foo//bar`);
  expect((await receivedByApp(page)).path).toBe("/echo/foo/bar");
});

test("a path with an escaped slash is refused", async ({ page }) => {
  expect((await page.goto(`${urls.app}/echo/an%2Fexample`))!.status()).toBe(400);
});
