import { test, expect, type APIRequestContext } from "@playwright/test";

import {
  authorizationUrl,
  discoverAS,
  exchangeCode,
  pkce,
  probeMcp,
  refreshAccessToken,
  validAuthorize,
  type ASMetadata,
  type AuthorizedFlow,
  type TokenResult,
} from "../mcp-client/oauth-raw.js";
import {
  AUTHENTICATE_SIGN_IN_URL,
  MCP_FILTERED_ORIGIN,
  MCP_FILTERED_URL,
  MCP_ORIGIN,
  MCP_SERVER_URL,
} from "../mcp-client/constants.js";
import { testUsers } from "../../shared/users.js";

// Host A is the mcp route, host B the mcp-filtered route; both are MCP server
// routes that allow alice. Alice always authorizes at A.

const ONLY_A = { a: 200, b: 401 };

test.describe("MCP access tokens are bound to the host they were issued for", () => {
  for (const host of ["A", "B"] as const) {
    test(`code and refresh token redeemed at ${host}'s token endpoint yield tokens for A`, async ({
      page,
      request,
    }) => {
      const flow = await validAuthorize(page, request, MCP_ORIGIN, testUsers.alice);
      const tokenEndpoint =
        host === "A" ? flow.as.token_endpoint : (await discoverB(request)).token_endpoint;

      const tokens = tokensFrom(
        await exchangeCode(request, tokenEndpoint, {
          code: flow.code,
          clientId: flow.clientId,
          redirectUri: flow.redirectUri,
          codeVerifier: flow.verifier,
        }),
      );
      expect(await statusByHost(request, tokens.accessToken)).toEqual(ONLY_A);

      const refreshed = tokensFrom(
        await refreshAccessToken(request, tokenEndpoint, {
          refreshToken: tokens.refreshToken,
          clientId: flow.clientId,
        }),
      );
      expect(await statusByHost(request, refreshed.accessToken)).toEqual(ONLY_A);
    });
  }

  test("access token for A signs the user in at A's authorization endpoint, not B's", async ({
    page,
    request,
  }) => {
    const flow = await validAuthorize(page, request, MCP_ORIGIN, testUsers.alice);
    const { accessToken } = tokensFrom(
      await exchangeCode(request, flow.as.token_endpoint, {
        code: flow.code,
        clientId: flow.clientId,
        redirectUri: flow.redirectUri,
        codeVerifier: flow.verifier,
      }),
    );

    const locationB = await authorizeWithBearer(request, await discoverB(request), flow, accessToken);
    expect(locationB.startsWith(AUTHENTICATE_SIGN_IN_URL), `B redirected to "${locationB}"`).toBe(true);

    const locationA = await authorizeWithBearer(request, flow.as, flow, accessToken);
    expect(locationA.startsWith(flow.redirectUri), `A redirected to ${locationA}`).toBe(true);
  });
});

function discoverB(request: APIRequestContext): Promise<ASMetadata> {
  return discoverAS(request, MCP_FILTERED_ORIGIN);
}

function tokensFrom(res: TokenResult): { accessToken: string; refreshToken: string } {
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  expect(res.body.access_token).toBeTruthy();
  expect(res.body.refresh_token).toBeTruthy();
  return {
    accessToken: res.body.access_token as string,
    refreshToken: res.body.refresh_token as string,
  };
}

async function statusByHost(
  request: APIRequestContext,
  accessToken: string,
): Promise<{ a: number; b: number }> {
  const [a, b] = await Promise.all([
    probeMcp(request, MCP_SERVER_URL, accessToken),
    probeMcp(request, MCP_FILTERED_URL, accessToken),
  ]);
  return { a: a.status, b: b.status };
}

async function authorizeWithBearer(
  request: APIRequestContext,
  as: ASMetadata,
  flow: AuthorizedFlow,
  accessToken: string,
): Promise<string> {
  const res = await request.get(
    authorizationUrl(as.authorization_endpoint, {
      clientId: flow.clientId,
      redirectUri: flow.redirectUri,
      codeChallenge: pkce().challenge,
    }),
    {
      headers: { authorization: `Bearer ${accessToken}` },
      maxRedirects: 0,
      failOnStatusCode: false,
    },
  );
  return res.headers()["location"] ?? "";
}
