/**
 * Upstream TLS: config validation for invalid tls_* combinations.
 * Test plan: Core.Upstream TLS (cert/key must both be set; mismatched pairs;
 * missing CA file).
 *
 * Each case mounts a deliberately-invalid single-route config; Pomerium logs a
 * fatal config error on boot (config/policy.go Policy.Validate) and exits. The
 * container binds NO host port, so these never contend for 8443 with a healthy
 * instance.
 */

import { expect, test } from "@playwright/test";
import { clientCertBase64, mismatchedKeyBase64 } from "../helpers/fixtures.js";
import { ROUTE_HOSTS, TLS_UPSTREAM_HOST, tlsUpstreamUrl } from "../setup/constants.js";
import { startPomeriumExpectingConfigError } from "../setup/containers.js";
import { CONTAINER_CERTS, generateConfig, type UpstreamTLS } from "../setup/pomerium-config.js";

interface Case {
  id: string;
  title: string;
  /** Built at test time: the certificates do not exist at module load. */
  tls: () => UpstreamTLS;
  error: string;
}

const cases: Case[] = [
  {
    id: "missing-ca-file",
    title: "tls_custom_ca_file points at a nonexistent path",
    tls: () => ({ customCAFile: CONTAINER_CERTS.missingFile }),
    error: `config: couldn't load client ca file: open ${CONTAINER_CERTS.missingFile}: no such file or directory`,
  },
  {
    id: "cert-without-key",
    title: "tls_client_cert without tls_client_key",
    tls: () => ({ clientCert: clientCertBase64() }),
    error: "config: client certificate key and cert both must be non-empty",
  },
  {
    id: "cert-file-without-key-file",
    title: "tls_client_cert_file without tls_client_key_file",
    tls: () => ({ clientCertFile: CONTAINER_CERTS.clientCert }),
    error: "config: client certificate key and cert both must be non-empty",
  },
  {
    id: "mismatched-inline",
    title: "tls_client_cert paired with a non-matching tls_client_key",
    tls: () => ({ clientCert: clientCertBase64(), clientKey: mismatchedKeyBase64() }),
    error: "config: couldn't decode client cert tls: private key does not match public key",
  },
  {
    id: "mismatched-file",
    title: "tls_client_cert_file paired with a non-matching tls_client_key_file",
    tls: () => ({
      clientCertFile: CONTAINER_CERTS.clientCert,
      clientKeyFile: CONTAINER_CERTS.mismatchedKey,
    }),
    error: "config: couldn't load client cert file tls: private key does not match public key",
  },
];

test.describe("Upstream TLS: config validation", () => {
  for (const c of cases) {
    test(`${c.id}: ${c.title} -> config error`, async () => {
      const configFile = generateConfig({
        name: `cfg-${c.id}`,
        routes: [{ host: ROUTE_HOSTS.customCa, to: tlsUpstreamUrl(TLS_UPSTREAM_HOST), tls: c.tls() }],
      });
      expect(await startPomeriumExpectingConfigError(configFile)).toContain(c.error);
    });
  }
});
