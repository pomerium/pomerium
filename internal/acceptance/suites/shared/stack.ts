// Shared testcontainers and OpenSSL certgen helpers for the TLS acceptance suites.

import { execFileSync } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import {
  GenericContainer,
  Wait,
  type StartedNetwork,
  type StartedTestContainer,
} from "testcontainers";

export const KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:26.5.2";
export const VERIFY_IMAGE =
  process.env.VERIFY_IMAGE ||
  "pomerium/verify@sha256:6d9dd40deae8d3ae7517485febf6fd4e7de2692e9dc1a2859c00e3426559af96";
export const POMERIUM_IMAGE = process.env.POMERIUM_IMAGE || "pomerium-acceptance:local";
export const CERTGEN_IMAGE = "alpine:3.21";

export const STARTUP_TIMEOUT_MS = 240_000;
export const POMERIUM_STARTUP_TIMEOUT_MS = 90_000;

export function withLogs(
  c: GenericContainer,
  prefix: string,
  enabled: boolean,
): GenericContainer {
  if (!enabled) return c;
  return c.withLogConsumer((stream) => {
    stream.on("data", (line) => process.stdout.write(`[${prefix}] ${line}`));
  });
}

export function keycloakContainer(
  network: StartedNetwork,
  hostname: string,
  importDir: string,
  logs: boolean,
): GenericContainer {
  return withLogs(
    new GenericContainer(KEYCLOAK_IMAGE)
      .withNetwork(network)
      .withNetworkAliases(hostname)
      .withExposedPorts({ container: 8080, host: 8080 }, 9000)
      .withEnvironment({
        KC_BOOTSTRAP_ADMIN_USERNAME: "admin",
        KC_BOOTSTRAP_ADMIN_PASSWORD: "admin",
        KC_HTTP_ENABLED: "true",
        KC_HOSTNAME: hostname,
        KC_HOSTNAME_STRICT: "false",
        KC_PROXY_HEADERS: "xforwarded",
      })
      .withBindMounts([{ source: importDir, target: "/opt/keycloak/data/import", mode: "ro" }])
      .withCommand(["start-dev", "--import-realm", "--health-enabled=true", "--http-port=8080"])
      .withWaitStrategy(Wait.forHttp("/health/ready", 9000).forStatusCode(200))
      .withStartupTimeout(STARTUP_TIMEOUT_MS),
    "keycloak",
    logs,
  );
}

export function verifyContainer(
  network: StartedNetwork,
  logs: boolean,
): GenericContainer {
  return withLogs(
    new GenericContainer(VERIFY_IMAGE)
      .withNetwork(network)
      .withNetworkAliases("upstream")
      .withWaitStrategy(Wait.forLogMessage(/starting http server/))
      .withStartupTimeout(STARTUP_TIMEOUT_MS),
    "upstream",
    logs,
  );
}

/** Start a container, retrying briefly if Docker has not released a fixed host port yet. */
export async function startWithPortRetry(
  container: GenericContainer,
): Promise<StartedTestContainer> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await container.start();
    } catch (err) {
      if (attempt >= 10 || !/port is already allocated/.test(String(err))) throw err;
      await sleep(1_000);
    }
  }
}

/** Run a suite's scripts/gen-certs.sh inside an Alpine container alongside parent scripts. */
export function runCertGenContainer(opts: {
  scriptsDir: string;
  parentScriptsDir: string;
  certsDir: string;
  logs: boolean;
}): void {
  try {
    execFileSync(
      "docker",
      [
        "run",
        "--rm",
        "-v", `${opts.scriptsDir}:/scripts:ro`,
        "-v", `${opts.parentScriptsDir}:/parent-scripts:ro`,
        "-v", `${opts.certsDir}:/certs`,
        CERTGEN_IMAGE,
        "/bin/sh",
        "/scripts/gen-certs.sh",
      ],
      { encoding: "utf8", stdio: opts.logs ? "inherit" : "pipe" },
    );
  } catch (err) {
    const stderr = (err as { stderr?: string }).stderr ?? "";
    throw new Error(`certificate generation container failed: ${(err as Error).message}\n${stderr}`);
  }
}
