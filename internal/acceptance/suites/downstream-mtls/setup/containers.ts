// testcontainers orchestration for the downstream mTLS e2e stack.
//
// Boot config-invariant services (network, Keycloak, verify upstream) once in
// global setup and export the network name to workers. Pomerium itself is
// started per spec file on host port 8443 (workers: 1).

import * as path from "node:path";
import {
  GenericContainer,
  Network,
  Wait,
  type StartedNetwork,
  type StartedTestContainer,
} from "testcontainers";
import {
  POMERIUM_IMAGE,
  POMERIUM_STARTUP_TIMEOUT_MS,
  keycloakContainer,
  startWithPortRetry,
  verifyContainer,
} from "../../shared/stack.js";
import { certPaths } from "../helpers/mtls.js";
import { waitForTLS } from "../helpers/raw-tls.js";
import { ensureCerts, type CertPaths } from "./certs.js";
import { AUTHENTICATE_HOSTNAME, KEYCLOAK_HOSTNAME, MTLS_HOSTNAME, SUITE_DIR } from "./constants.js";

const KEYCLOAK_IMPORT_DIR = path.resolve(SUITE_DIR, "..", "..", "keycloak");
const LOGS = !!process.env.MTLS_E2E_LOGS;
const NETWORK_ENV = "MTLS_E2E_NETWORK";

export interface BaseStack {
  network: StartedNetwork;
  keycloak: StartedTestContainer;
  upstream: StartedTestContainer;
}

let base: BaseStack | undefined;
let certsCache: CertPaths | undefined;

function certs(): CertPaths {
  certsCache ??= ensureCerts();
  return certsCache;
}

/** Boot the config-invariant services. Called from Playwright global setup. */
export async function startBaseStack(): Promise<BaseStack> {
  if (base) return base;

  certs();
  const network = await new Network().start();

  try {
    const results = await Promise.allSettled([
      keycloakContainer(network, KEYCLOAK_HOSTNAME, KEYCLOAK_IMPORT_DIR, LOGS).start(),
      verifyContainer(network, LOGS).start(),
    ]);
    const rejected = results.find((r): r is PromiseRejectedResult => r.status === "rejected");
    if (rejected) {
      await Promise.allSettled(
        results
          .filter((r): r is PromiseFulfilledResult<StartedTestContainer> => r.status === "fulfilled")
          .map((r) => r.value.stop()),
      );
      throw rejected.reason;
    }
    const [keycloak, upstream] = (results as PromiseFulfilledResult<StartedTestContainer>[]).map(
      (r) => r.value,
    );

    process.env[NETWORK_ENV] = network.getName();
    base = { network, keycloak, upstream };
    return base;
  } catch (err) {
    await network.stop().catch(() => {});
    throw err;
  }
}

/** Stop the config-invariant services. Called from Playwright global teardown. */
export async function stopBaseStack(): Promise<void> {
  if (!base) return;
  const { network, keycloak, upstream } = base;
  base = undefined;
  await Promise.allSettled([upstream.stop(), keycloak.stop()]);
  await network.stop().catch(() => {});
}

export interface PomeriumOptions {
  /** Host path of the config file to mount at /pomerium/config.yaml. */
  configFile: string;
  /** Extra environment variables (e.g. DOWNSTREAM_MTLS_CA_FILE). */
  env?: Record<string, string>;
  /**
   * Readiness gate: "healthz" (default) probes /healthz without a client cert;
   * use "client-cert-tls" under reject_connection where the handshake requires one.
   */
  wait?: "healthz" | "client-cert-tls";
}

export interface StartedPomerium {
  logs(): string[];
  clearLogs(): void;
  stop(): Promise<void>;
}

let currentPomerium: StartedPomerium | undefined;

export async function startPomerium(opts: PomeriumOptions): Promise<StartedPomerium> {
  const networkName = process.env[NETWORK_ENV];
  if (!networkName) {
    throw new Error(`${NETWORK_ENV} is not set - global setup must run before startPomerium`);
  }
  if (currentPomerium) await currentPomerium.stop();

  const lines: string[] = [];
  let container = new GenericContainer(POMERIUM_IMAGE)
    .withNetworkMode(networkName)
    .withNetworkAliases(AUTHENTICATE_HOSTNAME, MTLS_HOSTNAME)
    .withExposedPorts({ container: 8443, host: 8443 })
    .withEnvironment(opts.env ?? {})
    .withBindMounts([
      { source: opts.configFile, target: "/pomerium/config.yaml", mode: "ro" },
      { source: certs().certsDir, target: "/certs", mode: "ro" },
    ])
    .withLogConsumer((stream) => {
      stream.on("data", (line: string) => {
        lines.push(line);
        if (LOGS) process.stdout.write(`[pomerium] ${line}`);
      });
    })
    .withStartupTimeout(POMERIUM_STARTUP_TIMEOUT_MS);

  container =
    opts.wait === "client-cert-tls"
      ? container.withWaitStrategy(Wait.forLogMessage(/./))
      : container.withWaitStrategy(
          Wait.forHttp("/healthz", 8443).usingTls().allowInsecure().forStatusCode(200),
        );

  const startedContainer = await startWithPortRetry(container);
  const started: StartedPomerium = {
    logs: () => [...lines],
    clearLogs: () => {
      lines.length = 0;
    },
    stop: async () => {
      if (currentPomerium === started) currentPomerium = undefined;
      await startedContainer.stop().catch(() => {});
    },
  };
  currentPomerium = started;

  if (opts.wait === "client-cert-tls") {
    try {
      await waitForTLS({ servername: MTLS_HOSTNAME, ...certPaths("valid") });
    } catch (err) {
      await started.stop();
      throw err;
    }
  }

  return started;
}
