import { randomUUID } from "crypto";
import { BrowserContext, BrowserContextOptions, Page, test as base } from "@playwright/test";
import { login } from "../helpers/authn-flow.js";
import { keycloakAdmin } from "../helpers/keycloak.js";
import { urls } from "./test-data.js";
import { TestUser } from "./users.js";

export { expect } from "@playwright/test";

interface Fixtures {
  /** Open an isolated browser context that is closed after the test. */
  newContext: (options?: BrowserContextOptions) => Promise<BrowserContext>;
  /** Sign in through Keycloak in a new context and return its page. */
  signIn: (user: TestUser, targetUrl?: string) => Promise<Page>;
  /** Create a person in Keycloak whom only this test uses, so it can change or disable them. */
  newPerson: (groups?: string[]) => Promise<TestUser>;
}

export const test = base.extend<Fixtures>({
  newContext: async ({ browser }, use) => {
    const contexts: BrowserContext[] = [];
    await use(async (options) => {
      const context = await browser.newContext(options);
      contexts.push(context);
      return context;
    });
    await Promise.all(contexts.map((context) => context.close()));
  },

  signIn: async ({ newContext }, use) => {
    await use(async (user, targetUrl = urls.app) => {
      const page = await (await newContext()).newPage();
      await login(page, user, targetUrl);
      return page;
    });
  },

  newPerson: async ({ request }, use) => {
    const ids: string[] = [];
    await use(async (groups = ["/engineering"]) => {
      const username = `person-${randomUUID()}`;
      const email = `${username}@company.com`;
      const password = randomUUID();
      const created = await keycloakAdmin(request, "POST", "/users", {
        username,
        email,
        emailVerified: true,
        enabled: true,
        firstName: "Temporary",
        lastName: "Person",
        groups,
        attributes: { department: ["engineering"] },
        credentials: [{ type: "password", value: password }],
      });
      const id = created.headers().location.split("/").pop()!;
      ids.push(id);
      return { id, username, email, password, department: "engineering" };
    });
    await Promise.all(ids.map((id) => keycloakAdmin(request, "DELETE", `/users/${id}`)));
  },
});
