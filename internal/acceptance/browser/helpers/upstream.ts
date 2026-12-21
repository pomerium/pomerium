import { APIRequestContext, expect, Page, Response } from "@playwright/test";
import { urls } from "../fixtures/test-data.js";

/** What an upstream application says it received (see ws-server/server.js). */
export interface ReceivedRequest {
  app: string;
  path: string;
  host: string;
  headers: Record<string, string>;
  cookies: string[];
  identity?: { verified: boolean; reason?: string; claims?: Record<string, unknown> };
}

/** Read the request description rendered by the application in the current page. */
export async function receivedByApp(page: Page): Promise<ReceivedRequest> {
  return JSON.parse(await page.locator("#received").innerText());
}

/** Request an address of the current page's origin the way a script in that page would. */
export function fetchJson(page: Page, path = ""): Promise<{ status: number; body: any }> {
  return page.evaluate(async (path) => {
    const response = await fetch(path, { headers: { Accept: "application/json" } });
    return { status: response.status, body: await response.json() };
  }, path);
}

/**
 * List the requests whose path contains id, as recorded by the applications
 * themselves. Include an allowed request with the same id so that an empty
 * result cannot be mistaken for a denial.
 */
export async function requestsSeenByApps(
  request: APIRequestContext,
  id: string
): Promise<string[]> {
  const response = await request.get(urls.journal, { params: { id } });
  return response.json();
}

/** Assert that Pomerium, not an application, refused the navigation. */
export function expectForbiddenByPomerium(response: Response | null) {
  expect(response!.status()).toBe(403);
  expect(response!.headers()["x-pomerium-intercepted-response"]).toBe("true");
}

/** Poll check until it matches expected strictly within budgetMs from startedAt. */
export async function expectWithin<T>(
  check: () => Promise<T>,
  expected: T,
  budgetMs: number,
  label: string,
  startedAt = Date.now()
): Promise<void> {
  const remaining = budgetMs - (Date.now() - startedAt);
  if (remaining <= 0) {
    throw new Error(`${label} (elapsed ${Date.now() - startedAt}ms, budget ${budgetMs}ms)`);
  }
  try {
    await expect.poll(check, { timeout: remaining }).toBe(expected);
  } catch (err) {
    throw new Error(`${label} (elapsed ${Date.now() - startedAt}ms, budget ${budgetMs}ms)`, { cause: err });
  }
  const elapsed = Date.now() - startedAt;
  if (elapsed > budgetMs) {
    throw new Error(`${label} exceeded budget (elapsed ${elapsed}ms, budget ${budgetMs}ms)`);
  }
}
