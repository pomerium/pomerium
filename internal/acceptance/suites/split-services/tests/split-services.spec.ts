import { test, expect } from "@playwright/test";
import { waitForKeycloakLoginPage, submitLoginForm } from "../../shared/keycloak-login.js";
import { testUsers } from "../../shared/users.js";

test("four split Pomerium containers backed by PostgreSQL verify identity end to end", async ({
  page,
}) => {
  await page.goto("https://app.localhost.pomerium.io:8443/");
  await waitForKeycloakLoginPage(page, "keycloak.localhost.pomerium.io");
  await submitLoginForm(page, testUsers.alice.email, testUsers.alice.password);

  await expect(page).toHaveTitle("Pomerium Verify");
  await expect(page.getByText("Identity found and verified")).toBeVisible();
  await expect(page.getByRole("row", { name: "Email" }).first()).toContainText(
    testUsers.alice.email,
  );
});
