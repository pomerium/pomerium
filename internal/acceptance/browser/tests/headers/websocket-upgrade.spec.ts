import { randomUUID } from "crypto";
import { Page } from "@playwright/test";
import { test, expect } from "../../fixtures/test.js";
import { expectForbiddenByPomerium, requestsSeenByApps } from "../../helpers/upstream.js";
import { testUsers } from "../../fixtures/users.js";
import { urls } from "../../fixtures/test-data.js";

const bytes = [0, 1, 2, 255, 128];

/** Send a text and a binary message over a new WebSocket and return both answers, or null if it is refused. */
function exchange(page: Page, url: string): Promise<unknown[] | null> {
  return page.evaluate(
    ({ url, bytes }) =>
      new Promise<unknown[] | null>((resolve) => {
        const ws = new WebSocket(url.replace("https:", "wss:"));
        ws.binaryType = "arraybuffer";
        const answers: unknown[] = [];
        ws.onopen = () => {
          ws.send("hello");
          ws.send(new Uint8Array(bytes));
        };
        ws.onmessage = ({ data }) => {
          answers.push(typeof data === "string" ? data : [...new Uint8Array(data)]);
          if (answers.length === 2) resolve(answers);
        };
        ws.onerror = () => resolve(null);
      }),
    { url, bytes }
  );
}

test("WebSocket: the application sees its own host unless the route preserves the browser's", async ({
  signIn,
}) => {
  const page = await signIn(testUsers.alice);

  expect(await exchange(page, `${urls.app}/ws`)).toEqual(["websocket-server:8080 got hello", bytes]);
  expect(await exchange(page, `${urls.app}/ws-preserve-host`)).toEqual([
    "app.localhost.pomerium.io:8443 got hello",
    bytes,
  ]);
});

test("WebSocket: only a signed-in person with access can connect", async ({
  page,
  signIn,
  request,
}) => {
  const id = randomUUID();

  await page.goto(`${urls.app}/echo`);
  expect(await exchange(page, `${urls.finance}/signed-out/${id}`)).toBeNull();

  const charlie = await signIn(testUsers.charlie, urls.reports);
  expectForbiddenByPomerium(await charlie.goto(urls.finance));
  expect(await exchange(charlie, `${urls.finance}/denied/${id}`)).toBeNull();

  const alice = await signIn(testUsers.alice, urls.finance);
  expect(await exchange(alice, `${urls.finance}/allowed/${id}`)).toEqual(["finance:9002 got hello", bytes]);

  expect(await requestsSeenByApps(request, id)).toEqual([`GET finance/allowed/${id}`]);
});
