import { defineConfig, devices } from "@playwright/test";

/** Tests that change state shared by the whole stack, so they run one at a time. */
const serial = /@serial/;

export default defineConfig({
  testDir: "./tests",
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  reporter: [
    ["html", { outputFolder: "../artifacts/playwright/report", open: "never" }],
    ["json", { outputFile: "../artifacts/playwright/results.json" }],
    ["list"],
  ],
  outputDir: "../artifacts/playwright/test-results",

  use: {
    ...devices["Desktop Chrome"],
    ignoreHTTPSErrors: true,

    // CI publishes the report, and traces contain cookies and passwords
    trace: process.env.CI ? "off" : "retain-on-failure",

    screenshot: "only-on-failure",
    video: "retain-on-failure",
    actionTimeout: 10000,
    navigationTimeout: 30000,
  },

  timeout: 60000,
  expect: { timeout: 10000 },

  projects: [
    { name: "chromium", grepInvert: serial },
    { name: "serial", grep: serial, workers: 1 },
  ],
});
