import path from "path";
import { test, expect } from "../../fixtures/test.js";
import { urls } from "../../fixtures/test-data.js";

const certs = path.resolve(__dirname, "../../../certs/mtls");

for (const { name, cert, key, status } of [
  { name: "from the trusted CA opens the application", cert: "client-valid.crt", key: "client-valid.key", status: 200 },
  { name: "from an intermediate CA opens the application", cert: "client-chain-full.crt", key: "client-chain.key", status: 200 },
  { name: "from another CA is refused", cert: "client-wrong-ca.crt", key: "client-wrong-ca.key", status: 495 },
  { name: "that is missing is refused", cert: null, key: null, status: 495 },
]) {
  test(`a client certificate ${name}`, async ({ newContext }) => {
    const context = await newContext(
      cert
        ? { clientCertificates: [{ origin: urls.mtls, certPath: path.join(certs, cert), keyPath: path.join(certs, key!) }] }
        : {}
    );
    const page = await context.newPage();

    const response = (await page.goto(urls.mtls))!;
    expect(response.status()).toBe(status);
    expect(response.request().redirectedFrom()).toBeNull();
    if (status === 200) await expect(page).toHaveTitle("Pomerium Verify");
  });
}
