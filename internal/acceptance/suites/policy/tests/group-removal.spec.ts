import { execFileSync } from "node:child_process";
import { expect, Page, test } from "@playwright/test";
import { submitLoginForm } from "../../shared/keycloak-login";

const reports = "https://reports.localhost.pomerium.io:8443/";
const finance = "https://finance.localhost.pomerium.io:8443/";
const state = ".gen/browser.json";

async function toldAbout(page: Page) {
  return JSON.parse(await page.locator("body").innerText());
}

test("a person loses one application and keeps the other in the same session", async ({ page, context }) => {
  const name = `browser-${Date.now().toString(36)}`;
  execFileSync(".gen/traffic", ["person", "-name", name]);

  await page.goto(reports);
  await submitLoginForm(page, name, "password123");
  await page.waitForURL(reports);
  expect(await toldAbout(page)).toMatchObject({ App: "reports", Identity: { email: `${name}@example.com` } });

  await page.goto(finance);
  const before = await toldAbout(page);
  expect(before).toMatchObject({ App: "finance", Identity: { email: `${name}@example.com` } });
  expect(before.Identity.groups).toContain("engineering");

  await context.storageState({ path: state });
  console.log(
    execFileSync(".gen/traffic", ["run", "-scenario", "scenarios/group-removal.yaml", "-browser-user", name, "-browser-state", state], { encoding: "utf8" })
  );

  expect((await page.goto(reports))?.status()).toBe(403);
  expect(page.url()).toBe(reports);
  expect((await page.goto(finance))?.status()).toBe(200);
  const after = await toldAbout(page);
  expect(after.Identity.sub).toBe(before.Identity.sub);
  expect(after.Identity.sid).toBe(before.Identity.sid);
  expect(after.Identity.groups).toEqual(["contractors"]);
});
