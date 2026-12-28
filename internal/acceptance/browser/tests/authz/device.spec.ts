import { randomUUID } from "crypto";
import { test, expect } from "../../fixtures/test.js";
import { landedOn, submitLoginForm } from "../../helpers/authn-flow.js";
import { requestsSeenByApps } from "../../helpers/upstream.js";
import { urls } from "../../fixtures/test-data.js";

test("an enrolled device works after a new sign-in until it is removed, and another browser stays out", async ({
  page,
  newPerson,
  newContext,
  request,
}) => {
  const id = randomUUID();
  const enrollment = `${urls.device}/.pomerium/webauthn`;
  // Enrollment is saved on the person, so do not use a shared person
  const person = await newPerson();
  const devtools = await page.context().newCDPSession(page);
  await devtools.send("WebAuthn.enable");
  await devtools.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  await page.goto(`${urls.device}/enrolled/${id}`);
  await submitLoginForm(page, person);
  await page.getByRole("button", { name: "Register New Device" }).click();
  await expect.poll(() => landedOn(page)).toBe(`${urls.device}/enrolled/${id}`);

  await page.context().clearCookies();
  await page.goto(`${urls.device}/returned/${id}`);
  await submitLoginForm(page, person);
  await page.getByRole("button", { name: "Authenticate Existing Device" }).click();
  await expect.poll(() => landedOn(page)).toBe(`${urls.device}/returned/${id}`);

  const otherBrowser = await (await newContext()).newPage();
  await otherBrowser.goto(`${urls.device}/not-enrolled/${id}`);
  await submitLoginForm(otherBrowser, person);
  await expect.poll(() => landedOn(otherBrowser)).toBe(enrollment);

  await page.goto(`${urls.device}/.pomerium/`);
  await page.getByText("Devices Info").click();
  const removed = page.waitForResponse((response) => response.request().method() === "POST");
  await page.getByRole("button", { name: "Delete" }).click();
  expect((await removed).status()).toBe(302);
  await page.goto(`${urls.device}/removed/${id}`);
  await expect.poll(() => landedOn(page)).toBe(enrollment);

  expect(await requestsSeenByApps(request, id)).toEqual([
    `GET echo/enrolled/${id}`,
    `GET echo/returned/${id}`,
  ]);
});
