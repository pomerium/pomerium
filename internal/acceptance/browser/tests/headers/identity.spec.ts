import { test, expect } from "../../fixtures/test.js";
import { ReceivedRequest } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

test("the application receives the signed-in person's identity, never a forged one", async ({
  signIn,
}) => {
  const user = testUsers.alice;
  const page = await signIn(user, urls.reports);
  const fetchAsImpostor = (path: string): Promise<ReceivedRequest> =>
    page.evaluate(async (path) => {
      const headers = {
        "X-Pomerium-Jwt-Assertion": "forged",
        "X-Pomerium-Claim-Email": "ceo@company.com",
        "X-Pomerium-Claim-Groups": "owners",
        "X-Pomerium-Claim-Title": "CEO",
      };
      return (await fetch(path, { headers })).json();
    }, path);

  const received = await fetchAsImpostor("/");
  expect(received.identity).toEqual({
    verified: true,
    claims: {
      iss: "reports.localhost.pomerium.io",
      aud: "reports.localhost.pomerium.io",
      sub: user.id,
      email: user.email,
      groups: ["admins", "engineering"],
    },
  });
  expect(received.headers).toMatchObject({
    "x-pomerium-claim-email": user.email,
    "x-pomerium-claim-groups": "admins,engineering",
    "x-pomerium-claim-department": user.department,
    // Alice has no title, so Pomerium must blank the header and not let the forged one through
    "x-pomerium-claim-title": "",
  });

  const anonymous = await fetchAsImpostor("/anonymous");
  expect(anonymous.identity).toEqual({ verified: false, reason: "missing assertion" });
  expect(Object.keys(anonymous.headers).filter((name) => name.includes("claim"))).toEqual([]);
});

test("Verify confirms the identity that Pomerium signed", async ({ signIn }) => {
  const page = await signIn(testUsers.alice);

  await expect(page.getByText("Identity found and verified")).toBeVisible();
  await expect(page.getByRole("row", { name: "Email" }).first()).toContainText(
    testUsers.alice.email
  );
});

for (const { user, role } of [
  { user: testUsers.alice, role: "Admin" },
  { user: testUsers.charlie, role: "Viewer" },
]) {
  test(`Grafana opens as ${user.username} with the ${role} role and no second login`, async ({
    signIn,
  }) => {
    const page = await signIn(user, `${urls.grafana}/profile`);

    await expect(page.getByLabel("Email")).toHaveValue(user.email);
    await expect(page.getByRole("cell", { name: role, exact: true })).toBeVisible();
  });
}
