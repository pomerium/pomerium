import { execFileSync } from "child_process";
import { randomUUID } from "crypto";
import { readFileSync } from "fs";
import path from "path";
import { APIRequestContext } from "@playwright/test";
import { test, expect } from "../../fixtures/test.js";
import { recordKeycloakRequests } from "../../helpers/authn-flow.js";
import {
  expectForbiddenByPomerium,
  expectWithin,
  receivedByApp,
  requestsSeenByApps,
} from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

const composeProject =
  process.env.COMPOSE_PROJECT_NAME ?? process.env.COMPOSE_PROJECT ?? "acceptance";
const acceptanceDir = path.resolve(__dirname, "../../..");
const seed = readFileSync(path.join(acceptanceDir, "pomerium/reload.yaml"), "utf-8");

/** Policy reloads must converge within this budget, measured from the config write. */
const policyReloadBudgetMs = 30_000;

function writeConfig(config: string) {
  execFileSync(
    "docker",
    [
      "compose", "-p", composeProject, "exec", "-T", "pomerium-reload", "/busybox/sh", "-c",
      "cat > /tmp/next.yaml && mv /tmp/next.yaml /tmp/config.yaml",
    ],
    { cwd: acceptanceDir, input: config }
  );
}

/** Give the team application to one group and wait until Pomerium serves that revision. */
async function giveTeamAppTo(group: string, request: APIRequestContext): Promise<number> {
  const revision = randomUUID();
  const changedAt = Date.now();
  writeConfig(
    seed
      .replace("body: seed", `body: ${revision}`)
      .replace("claim/groups: engineering", `claim/groups: ${group}`)
  );
  await expectWithin(
    async () => (await request.get(`${urls.reloadTeam}/revision`)).text(),
    revision,
    policyReloadBudgetMs,
    "reload revision did not appear",
    changedAt
  );
  return changedAt;
}

test.afterEach(() => writeConfig(seed));

test("a policy change takes effect during an existing session", { tag: "@serial" }, async ({ signIn, request }) => {
  const id = randomUUID();
  const page = await signIn(testUsers.charlie, urls.reloadOther);
  const keycloakRequests = recordKeycloakRequests(page);
  const expectedIdentity = {
    "x-pomerium-claim-email": testUsers.charlie.email,
    "x-pomerium-claim-groups": "engineering",
  };

  for (const { group, status } of [
    { group: "engineering", status: 200 },
    { group: "admins", status: 403 },
    { group: "engineering", status: 200 },
  ]) {
    const changedAt = await giveTeamAppTo(group, request);
    // Without the id, because a visit before the reload can still get the earlier answer
    await expectWithin(
      async () => (await page.goto(`${urls.reloadTeam}/probe`))!.status(),
      status,
      policyReloadBudgetMs,
      `policy change to ${group} (expected ${status}) did not apply`,
      changedAt
    );

    const team = await page.goto(`${urls.reloadTeam}/team/${id}`);
    if (status === 403) {
      // Distinguish a policy denial from a lost session or redirect to login
      expectForbiddenByPomerium(team);
    } else {
      expect(team!.status()).toBe(200);
      expect((await receivedByApp(page)).headers).toMatchObject(expectedIdentity);
    }

    expect((await page.goto(`${urls.reloadOther}/other/${id}`))!.status()).toBe(200);
    expect((await receivedByApp(page)).headers).toMatchObject(expectedIdentity);
  }

  expect(keycloakRequests).toEqual([]);
  expect(await requestsSeenByApps(request, id)).toEqual([
    `GET echo/team/${id}`,
    `GET echo/other/${id}`,
    // While access is revoked, only the other application is reached
    `GET echo/other/${id}`,
    `GET echo/team/${id}`,
    `GET echo/other/${id}`,
  ]);
});
