// Pomerium asks the user to approve each MCP client before it issues an
// authorization code. This helper approves that consent page.

import type { Page } from "@playwright/test";

/**
 * Click Authorize on the consent page. `code` is the pending authorization
 * code: if it settles first (a returning client, or an authorization error),
 * no consent page is coming and the caller handles the outcome. A failure to
 * find the button is thrown, so it is not reported as a missing code later.
 */
export async function approveConsent(page: Page, code: Promise<string>): Promise<void> {
  const authorize = page.getByRole("button", { name: "Authorize", exact: true });
  const shown = await Promise.race([
    authorize.waitFor({ state: "visible" }).then(() => true),
    code.then(
      () => false,
      () => false,
    ),
  ]);
  if (shown) await authorize.click();
}
