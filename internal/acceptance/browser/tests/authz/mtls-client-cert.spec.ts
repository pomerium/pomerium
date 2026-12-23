import path from "path";
import { test, expect } from "../../fixtures/test.js";
import { urls } from "../../fixtures/test-data.js";

const certs = path.resolve(__dirname, "../../../certs/mtls");

for (const { name, cert, status } of [
  { name: "from the trusted CA opens the application", cert: "client-valid", status: 200 },
  { name: "from another CA is refused", cert: "client-wrong-ca", status: 495 },
]) {
  test(`a client certificate ${name}`, async ({ newContext }) => {
    const [certPath, keyPath] = ["crt", "key"].map((ext) => path.join(certs, `${cert}.${ext}`));
    const context = await newContext({
      clientCertificates: [{ origin: urls.mtls, certPath, keyPath }],
    });
    const page = await context.newPage();

    const response = (await page.goto(urls.mtls))!;
    expect(response.status()).toBe(status);
    expect(response.request().redirectedFrom()).toBeNull();
    if (status === 200) await expect(page).toHaveTitle("Pomerium Verify");
  });
}
