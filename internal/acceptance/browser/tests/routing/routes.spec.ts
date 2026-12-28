import { test, expect } from "../../fixtures/test.js";
import { expectLoginPage } from "../../helpers/authn-flow.js";
import { receivedByApp } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

const wild = (subdomain: string) => `https://${subdomain}wild.localhost.pomerium.io:8443`;

for (const { name, url, app } of [
  { name: "wildcard host with two levels", url: `${wild("a.b.")}/`, app: "echo" },
  { name: "exact host before an earlier wildcard", url: `${wild("pinned.")}/pinned`, app: "reports" },
  { name: "route without a port", url: `${urls.anyPort}/`, app: "reports" },
  { name: "exact path", url: `${urls.routes}/exact?page=2`, app: "reports" },
  { name: "exact path with a trailing slash", url: `${urls.routes}/exact/`, app: "echo" },
  { name: "prefix inside a longer word", url: `${urls.routes}/teamwork`, app: "reports" },
  { name: "first declared prefix", url: `${urls.routes}/team/private`, app: "reports" },
  { name: "regular expression", url: `${urls.routes}/orders/12`, app: "finance" },
  { name: "regular expression without a match", url: `${urls.routes}/orders/new`, app: "echo" },
]) {
  test(`route selection: ${name}`, async ({ page }) => {
    expect((await page.goto(url))!.status()).toBe(200);

    const { pathname, search } = new URL(url);
    expect(await receivedByApp(page)).toMatchObject({ app, path: pathname + search });
  });
}

for (const { name, from, to, app } of [
  { name: "to another host keeps path and query", from: "/moved/a?x=1", to: `${urls.anyPort}/moved/a?x=1`, app: "reports" },
  { name: "of a prefix keeps the rest and drops the query", from: "/old/a?x=1", to: `${urls.routes}/new/a`, app: "echo" },
  { name: "of a whole path", from: "/retired-page/a", to: `${urls.routes}/replacement`, app: "echo" },
]) {
  test(`redirect ${name}`, async ({ page }) => {
    await page.goto(urls.routes + from);

    expect(page.url()).toBe(to);
    const { pathname, search } = new URL(to);
    expect(await receivedByApp(page)).toMatchObject({ app, path: pathname + search });
  });
}

for (const { name, from, to } of [
  { name: "a prefix", from: "/legacy/users?x=1", to: "/v2/users?x=1" },
  { name: "a prefix to the root", from: "/mounted/users", to: "/users" },
  { name: "a regular expression", from: "/service/billing/7", to: "/7/instance/billing" },
]) {
  test(`path rewrite changes ${name}`, async ({ page }) => {
    await page.goto(urls.routes + from);

    expect(page.url()).toBe(urls.routes + from);
    expect((await receivedByApp(page)).path).toBe(to);
  });
}

const publicHost = new URL(urls.routes).host;
for (const { name, path, host, forwardedHost } of [
  { name: "default", path: "/", host: "websocket-server:8080", forwardedHost: publicHost },
  { name: "preserved", path: "/host/preserved", host: publicHost, forwardedHost: undefined },
  { name: "fixed", path: "/host/fixed", host: "rewritten.example.internal", forwardedHost: publicHost },
  { name: "taken from the path", path: "/host/tenant/acme/home", host: "acme.example.internal", forwardedHost: publicHost },
  { name: "fixed, with X-Forwarded-Host removed", path: "/host/unannounced", host: "rewritten.example.internal", forwardedHost: undefined },
]) {
  test(`upstream host: ${name}`, async ({ page }) => {
    await page.goto(urls.routes + path);

    const received = await receivedByApp(page);
    expect(received.host).toBe(host);
    expect(received.headers["x-forwarded-host"]).toBe(forwardedHost);
  });
}

test("request and response headers are set, removed, and rewritten for one route", async ({
  page,
}) => {
  await page.goto(urls.routes);
  const request = (path: string) =>
    page.evaluate(async (path) => {
      const response = await fetch(path, { headers: { "X-Test-Removed": "from-browser" } });
      return {
        received: (await response.json()).headers,
        frameOptions: response.headers.get("x-frame-options"),
        location: response.headers.get("x-test-location"),
      };
    }, path);

  const changed = await request("/headers");
  expect(changed).toMatchObject({
    received: { "x-test-set": "from-pomerium" },
    frameOptions: "DENY",
    location: "https://public.example/report",
  });
  expect(changed.received).not.toHaveProperty("x-test-removed");

  const unchanged = await request("/other");
  expect(unchanged).toMatchObject({
    received: { "x-test-removed": "from-browser" },
    frameOptions: "SAMEORIGIN",
    location: "http://internal.example/report",
  });
  expect(unchanged.received).not.toHaveProperty("x-test-set");
});

test("a direct response still needs sign-in", async ({ page, signIn }) => {
  const notice = `${urls.routes}/notice`;
  await page.goto(notice);
  await expectLoginPage(page);

  const signedIn = await signIn(testUsers.charlie);
  const response = await signedIn.goto(notice);

  expect(response!.status()).toBe(410);
  expect(await response!.text()).toBe("This application was retired.");
});
