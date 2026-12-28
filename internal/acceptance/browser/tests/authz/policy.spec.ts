import { randomUUID } from "crypto";
import { test, expect } from "../../fixtures/test.js";
import { expectForbiddenByPomerium, requestsSeenByApps } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

const { alice, bob, charlie, diana } = testUsers;

/** Each denied person differs from an allowed one in the attribute the policy tests. */
const policies = [
  { name: "email domain", path: "/by-domain", allowed: [alice], denied: [diana] },
  { name: "email address", path: "/by-email", allowed: [charlie], denied: [alice] },
  { name: "user ID", path: "/by-user", allowed: [charlie], denied: [alice] },
  {
    name: "group and department together",
    path: "/by-department-and-group",
    allowed: [alice],
    denied: [charlie, diana],
  },
  { name: "deny before allow", path: "/deny-bob", allowed: [charlie], denied: [bob] },
  { name: "reject everyone", path: "/closed", allowed: [], denied: [alice] },
];

for (const { name, path, allowed, denied } of policies) {
  test(`policy: ${name}`, async ({ signIn }) => {
    for (const user of allowed) await signIn(user, urls.app + path);
    for (const user of denied) {
      const page = await signIn(user, `${urls.app}/open`);
      expectForbiddenByPomerium(await page.goto(urls.app + path));
    }
  });
}

test("policy: HTTP method", async ({ signIn, request }) => {
  const id = randomUUID();
  const page = await signIn(charlie, `${urls.app}/no-delete/${id}`);

  const [denied] = await Promise.all([
    page.waitForResponse((response) => response.request().method() === "DELETE"),
    page.evaluate(async () => void (await fetch("", { method: "DELETE" }))),
  ]);
  expectForbiddenByPomerium(denied);

  expect(await requestsSeenByApps(request, id)).toEqual([`GET echo/no-delete/${id}`]);
});

test("policy: HTTP path", async ({ signIn }) => {
  const page = await signIn(charlie, `${urls.app}/handbook/public/a`);

  expectForbiddenByPomerium(await page.goto(`${urls.app}/handbook/private/a`));
});
