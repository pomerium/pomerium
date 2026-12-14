// Unit tests for approveConsent. Run with: node --test
import assert from "node:assert/strict";
import { test } from "node:test";

import { approveConsent } from "./consent.ts";

function fakePage(waitFor) {
  const calls = { clicks: 0 };
  const page = {
    getByRole: () => ({
      waitFor,
      click: async () => {
        calls.clicks++;
      },
    }),
  };
  return { page, calls };
}

const never = new Promise(() => {});

test("clicks Authorize when the consent page is shown", async () => {
  const { page, calls } = fakePage(async () => {});
  await approveConsent(page, never);
  assert.equal(calls.clicks, 1);
});

test("does not click when the code arrives first", async () => {
  const { page, calls } = fakePage(() => never);
  await approveConsent(page, Promise.resolve("code"));
  assert.equal(calls.clicks, 0);
});

test("does not click or throw when the authorization fails first", async () => {
  const { page, calls } = fakePage(() => never);
  await approveConsent(page, Promise.reject(new Error("access_denied")));
  assert.equal(calls.clicks, 0);
});

test("surfaces a consent page failure instead of hiding it", async () => {
  const failure = new Error("Authorize locator matched multiple buttons");
  const { page } = fakePage(async () => {
    throw failure;
  });
  await assert.rejects(approveConsent(page, never), (err) => err === failure);
});
