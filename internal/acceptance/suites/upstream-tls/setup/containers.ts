// testcontainers orchestration for the upstream TLS/mTLS e2e stack.
//
// Everything boots once in global setup: network, Keycloak, verify upstream,
// four Node TLS echo upstreams, and one shared Pomerium serving all route
// variants on host port 8443. Config-validation specs boot port-less containers
// via startPomeriumExpectingConfigError.

import * as path from "node:path";
import {
  GenericContainer,
  Network,
  StartupCheckStrategy,
  Wait,
  type StartedNetwork,
  type StartedTestContainer,
  type StartupStatus,
} from "testcontainers";
import {
  POMERIUM_IMAGE,
  POMERIUM_STARTUP_TIMEOUT_MS,
  STARTUP_TIMEOUT_MS,
  keycloakContainer,
  startWithPortRetry,
  verifyContainer,
  withLogs,
} from "../../shared/stack.js";
import { ensureCerts, type CertPaths } from "./certs.js";
import {
  ALL_ROUTE_HOSTNAMES,
  AUTHENTICATE_HOSTNAME,
  CERTS_DIR,
  KEYCLOAK_HOSTNAME,
  MTLS_UPSTREAM_HOST,
  RENEG_UPSTREAM_HOST,
  SNI_BACKEND_NAME,
  SNI_UPSTREAM_HOST,
  SUITE_DIR,
  TLS_UPSTREAM_HOST,
  TLS_UPSTREAM_PORT,
} from "./constants.js";

const KEYCLOAK_IMPORT_DIR = path.resolve(SUITE_DIR, "..", "..", "keycloak");
const UPSTREAM_SERVER_JS = path.join(SUITE_DIR, "upstream", "server.js");
const NODE_IMAGE =
  process.env.NODE_IMAGE ||
  "node:22-alpine@sha256:16e22a550f3863206a3f701448c45f7912c6896a62de43add43bb9c86130c3e2";
const CONFIG_ERROR_TIMEOUT_MS = 45_000;
const LOGS = !!process.env.UPSTREAM_TLS_E2E_LOGS;
const NETWORK_ENV = "UPSTREAM_TLS_E2E_NETWORK";

const C = {
  serverTlsCert: "/certs/upstream/server-tls.crt",
  serverTlsKey: "/certs/upstream/server-tls.key",
  serverMtlsCert: "/certs/upstream/server-mtls.crt",
  serverMtlsKey: "/certs/upstream/server-mtls.key",
  serverRenegCert: "/certs/upstream/server-reneg.crt",
  serverRenegKey: "/certs/upstream/server-reneg.key",
  serverSniDecoyCert: "/certs/upstream/server-sni-decoy.crt",
  serverSniDecoyKey: "/certs/upstream/server-sni-decoy.key",
  serverSniBackendCert: "/certs/upstream/server-sni-backend.crt",
  serverSniBackendKey: "/certs/upstream/server-sni-backend.key",
  clientCA: "/certs/upstream/client-ca.crt",
} as const;

export interface BaseStack {
  network: StartedNetwork;
  containers: StartedTestContainer[];
}

let base: BaseStack | undefined;
let certsCache: CertPaths | undefined;

function certs(): CertPaths {
  certsCache ??= ensureCerts();
  return certsCache;
}

function nodeUpstream(
  network: StartedNetwork,
  alias: string,
  env: Record<string, string>,
): GenericContainer {
  return withLogs(
    new GenericContainer(NODE_IMAGE)
      .withNetwork(network)
      .withNetworkAliases(alias)
      .withUser("node")
      .withEnvironment({ PORT: String(TLS_UPSTREAM_PORT), ...env })
      .withBindMounts([
        { source: UPSTREAM_SERVER_JS, target: "/app/server.js", mode: "ro" },
        { source: CERTS_DIR, target: "/certs", mode: "ro" },
      ])
      .withCommand(["node", "/app/server.js"])
      .withWaitStrategy(Wait.forLogMessage(/upstream-echo .* listening/))
      .withStartupTimeout(STARTUP_TIMEOUT_MS),
    alias,
    LOGS,
  );
}

/** Boot the config-invariant services. Called from Playwright global setup. */
export async function startBaseStack(): Promise<BaseStack> {
  if (base) return base;

  certs();
  const network = await new Network().start();

  try {
    const defs = [
      keycloakContainer(network, KEYCLOAK_HOSTNAME, KEYCLOAK_IMPORT_DIR, LOGS),
      verifyContainer(network, LOGS),
      nodeUpstream(network, TLS_UPSTREAM_HOST, {
        MODE: "tls",
        CERT: C.serverTlsCert,
        KEY: C.serverTlsKey,
      }),
      nodeUpstream(network, MTLS_UPSTREAM_HOST, {
        MODE: "mtls",
        CERT: C.serverMtlsCert,
        KEY: C.serverMtlsKey,
        CA: C.clientCA,
      }),
      nodeUpstream(network, SNI_UPSTREAM_HOST, {
        MODE: "sni",
        CERT: C.serverSniDecoyCert,
        KEY: C.serverSniDecoyKey,
        CERT2: C.serverSniBackendCert,
        KEY2: C.serverSniBackendKey,
        SNI_MATCH: SNI_BACKEND_NAME,
      }),
      nodeUpstream(network, RENEG_UPSTREAM_HOST, {
        MODE: "reneg",
        CERT: C.serverRenegCert,
        KEY: C.serverRenegKey,
      }),
    ];
    const results = await Promise.allSettled(defs.map((c) => c.start()));
    const started = results
      .filter((r): r is PromiseFulfilledResult<StartedTestContainer> => r.status === "fulfilled")
      .map((r) => r.value);
    const rejected = results.find((r): r is PromiseRejectedResult => r.status === "rejected");
    if (rejected) {
      await Promise.allSettled(started.map((c) => c.stop()));
      throw rejected.reason;
    }

    process.env[NETWORK_ENV] = network.getName();
    base = { network, containers: started };
    return base;
  } catch (err) {
    await network.stop().catch(() => {});
    throw err;
  }
}

/** Stop the config-invariant services. Called from Playwright global teardown. */
export async function stopBaseStack(): Promise<void> {
  if (!base) return;
  const { network, containers } = base;
  base = undefined;
  await Promise.allSettled(containers.map((c) => c.stop()));
  await network.stop().catch(() => {});
}

export interface StartedPomerium {
  stop(): Promise<void>;
}

let currentPomerium: StartedPomerium | undefined;

function pomeriumContainer(networkName: string, configFile: string): GenericContainer {
  return withLogs(
    new GenericContainer(POMERIUM_IMAGE).withNetworkMode(networkName).withBindMounts([
      { source: configFile, target: "/pomerium/config.yaml", mode: "ro" },
      { source: certs().certsDir, target: "/certs", mode: "ro" },
    ]),
    "pomerium",
    LOGS,
  );
}

function requireNetwork(): string {
  const networkName = process.env[NETWORK_ENV];
  if (!networkName) {
    throw new Error(`${NETWORK_ENV} is not set - global setup must run before startPomerium`);
  }
  return networkName;
}

export async function startPomerium(configFile: string): Promise<StartedPomerium> {
  const networkName = requireNetwork();
  if (currentPomerium) await currentPomerium.stop();

  const container = pomeriumContainer(networkName, configFile)
    .withNetworkAliases(AUTHENTICATE_HOSTNAME, ...ALL_ROUTE_HOSTNAMES)
    .withExposedPorts({ container: 8443, host: 8443 })
    .withWaitStrategy(Wait.forHttp("/healthz", 8443).usingTls().allowInsecure().forStatusCode(200))
    .withStartupTimeout(POMERIUM_STARTUP_TIMEOUT_MS);

  const startedContainer = await startWithPortRetry(container);
  const started: StartedPomerium = {
    stop: async () => {
      if (currentPomerium === started) currentPomerium = undefined;
      await startedContainer.stop().catch(() => {});
    },
  };
  currentPomerium = started;
  return started;
}

export async function stopCurrentPomerium(): Promise<void> {
  if (currentPomerium) await currentPomerium.stop();
}

/** Ready once the process has exited by itself with a nonzero status. */
class NonzeroExitStrategy extends StartupCheckStrategy {
  async checkStartupState(
    ...[docker, id]: Parameters<StartupCheckStrategy["checkStartupState"]>
  ): Promise<StartupStatus> {
    const { State } = await docker.getContainer(id).inspect();
    if (State.Status !== "exited") return "PENDING";
    return State.ExitCode === 0 ? "FAIL" : "SUCCESS";
  }
}

export async function startPomeriumExpectingConfigError(configFile: string): Promise<string> {
  const container = await pomeriumContainer(requireNetwork(), configFile)
    .withWaitStrategy(new NonzeroExitStrategy())
    .withStartupTimeout(CONFIG_ERROR_TIMEOUT_MS)
    .start();
  try {
    let output = "";
    for await (const chunk of await container.logs()) output += chunk;
    return output;
  } finally {
    await container.stop();
  }
}
