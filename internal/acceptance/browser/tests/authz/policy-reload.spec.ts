import { execFileSync } from "child_process";
import { randomUUID } from "crypto";
import { readFileSync } from "fs";
import path from "path";
import { APIRequestContext } from "@playwright/test";
import { test, expect } from "../../fixtures/test.js";
import { recordKeycloakRequests } from "../../helpers/authn-flow.js";
import { requestsSeenByApps } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

const composeProject =
  process.env.COMPOSE_PROJECT_NAME ?? process.env.COMPOSE_PROJECT ?? "acceptance";
const acceptanceDir = path.resolve(__dirname, "../../..");
const seed = readFileSync(path.join(acceptanceDir, "pomerium/reload.yaml"), "utf-8");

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
async function giveTeamAppTo(group: string, request: APIRequestContext) {
  const revision = randomUUID();
  writeConfig(
    seed
      .replace("body: seed", `body: ${revision}`)
      .replace("claim/groups: engineering", `claim/groups: ${group}`)
  );
  await expect
    .poll(async () => (await request.get(`${urls.reloadTeam}/revision`)).text())
    .toBe(revision);
}

test.afterEach(() => writeConfig(seed));

test("a policy change takes effect during an existing session", { tag: "@serial" }, async ({ signIn, request }) => {
  const id = randomUUID();
  const page = await signIn(testUsers.charlie, urls.reloadOther);
  const keycloakRequests = recordKeycloakRequests(page);
  const visit = async (url: string) => (await page.goto(url))!.status();

  for (const { group, status } of [
    { group: "engineering", status: 200 },
    { group: "admins", status: 403 },
    { group: "engineering", status: 200 },
  ]) {
    await giveTeamAppTo(group, request);
    // Without the id, because a visit before the reload can still get the earlier answer
    await expect.poll(() => visit(`${urls.reloadTeam}/probe`)).toBe(status);
    expect(await visit(`${urls.reloadTeam}/team/${id}`)).toBe(status);
    expect(await visit(`${urls.reloadOther}/other/${id}`)).toBe(200);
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
