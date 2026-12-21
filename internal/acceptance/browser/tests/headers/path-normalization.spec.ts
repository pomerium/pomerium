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

for (const path of [
  "/echo;jsessionid=1234",
  "/echo/foo;x=y/bar",
  "/echo/file%3Bname",
  "/echo/..%3b/admin",
]) {
  test(`should reject request whose path contains a semicolon: ${path}`, async ({ request }) => {
    const response = await request.get(`${urls.app}${path}`);
    expect(response.status()).toBe(400);
  });
}

// Envoy's path normalization (normalize_path) treats a "..;x" segment as
// ".." before any HTTP filter runs, so the semicolon is gone by the time the
// reject filter sees the path.
test("should resolve a dot-dot segment with a semicolon before routing", async ({ request }) => {
  const response = await request.get(`${urls.app}/echo/foo/..;x/bar`, {
    headers: { Accept: "application/json" },
  });
  expect(response.status()).toBe(200);
  expect((await response.json()).path).toBe("/echo/bar");
});

test("should allow a semicolon, literal or encoded, in the query string", async ({ request }) => {
  const response = await request.get(`${urls.app}/echo/foo?a=1;b=2&c=%3B`, {
    headers: { Accept: "application/json" },
  });
  expect(response.status()).toBe(200);
  expect((await response.json()).path).toBe("/echo/foo?a=1;b=2&c=%3B");
});
