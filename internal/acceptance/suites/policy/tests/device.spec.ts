import { execFileSync } from "node:child_process";
import { expect, test } from "@playwright/test";
import { submitLoginForm } from "../../shared/keycloak-login";

const registered = "https://registered.localhost.pomerium.io:8443/";
const approved = "https://approved.localhost.pomerium.io:8443/";

test("a device opens an application once it is registered, and another once it is approved", async ({ page, context, browser }) => {
  test.setTimeout(240_000); // Authorize may keep a record for a minute, and this waits for two changes
  const name = `device-${Date.now().toString(36)}`;
  execFileSync(".gen/traffic", ["person", "-name", name]);
  const devtools = await context.newCDPSession(page);
  await devtools.send("WebAuthn.enable");
  await devtools.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  // Pomerium's own status for a device that a rule does not accept
  const deviceRefused = 450;
  const approvedAnswers = () => expect.poll(async () => (await page.goto(approved))?.status(), { timeout: 70_000 });

  await page.goto(registered);
  await submitLoginForm(page, name, "password123");
  await page.getByRole("button", { name: "Register New Device" }).click();
  await page.waitForURL(registered);
  expect(JSON.parse(await page.locator("body").innerText())).toMatchObject({ App: "registered", Identity: { email: `${name}@example.com` } });

  expect((await page.goto(approved))?.status()).toBe(deviceRefused);
  execFileSync(".gen/traffic", ["approve", "-name", name]);
  await approvedAnswers().toBe(200);
  execFileSync(".gen/traffic", ["approve", "-name", name, "-withdraw"]);
  await approvedAnswers().toBe(deviceRefused);

  const other = await (await browser.newContext({ ignoreHTTPSErrors: true })).newPage();
  await other.goto(registered);
  await submitLoginForm(other, name, "password123");
  await other.waitForURL(/\/\.pomerium\/webauthn/);
});
