// Checks on the suite Makefiles and READMEs. Run with: node --test
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SUITES_DIR = path.dirname(fileURLToPath(import.meta.url));
const SUITES = ["mcp", "downstream-mtls", "upstream-tls", "split-services"];

for (const suite of SUITES) {
  const dir = path.join(SUITES_DIR, suite);

  test(`${suite}: bare make shows help and does not build the image`, () => {
    const output = execFileSync("make", ["--no-print-directory", "-n", "-C", dir], {
      encoding: "utf8",
    });
    assert.match(output, /e2e targets:/);
    assert.doesNotMatch(output, /docker build/);
  });

  test(`${suite}: README says direct playwright runs need make image`, () => {
    const readme = readFileSync(path.join(dir, "README.md"), "utf8");
    assert.match(readme, /make image/);
  });
}
