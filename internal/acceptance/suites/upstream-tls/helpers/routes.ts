// Primitives for the browser-driven route tests. Specs navigate as the
// logged-in user (the page is pre-authenticated via storageState) inside
// explicit test.step blocks and assert on what the browser receives: a 200
// with the echo JSON means Pomerium completed the upstream TLS handshake and
// proxied the request; a 503 means the handshake failed and Pomerium served
// the branded upstream error page (an Envoy local reply) showing Envoy's own
// diagnostics (config/envoyconfig/local_reply.go).

import type { Page, Response } from "@playwright/test";
import { routeUrl, type RouteKey } from "../setup/constants.js";
import { gotoStable } from "./nav.js";

/** TLS facts reported by the Node echo upstream (mirrors upstream/server.js). */
export interface EchoTLS {
  protocol: string | null;
  cipher: string | null;
  /** SNI the upstream received (what Envoy sent). */
  servername: string | null;
  /** Whether the presented client certificate verified (mTLS upstream). */
  authorized: boolean;
  authorizationError: string | null;
  peerCertificate: {
    subject: Record<string, string> | null;
    issuer: Record<string, string> | null;
    subjectaltname: string | null;
  } | null;
}

/** Parsed response body from the Node echo upstream. */
export interface EchoJson {
  mode: string;
  method: string;
  path: string;
  /**
   * True only when a server-initiated renegotiation completed before this
   * response (reneg mode, GET /reneg) - guards the allow-renegotiation
   * positive case against a quiet 200 that never renegotiated.
   */
  renegotiated: boolean;
  tls: EchoTLS;
  /** Request headers matching x-pomerium-claim-* ONLY (server.js allowlist). */
  claims: Record<string, string>;
}

/**
 * Navigate (as the logged-in user) to a route and return the final response
 * for the spec's steps to assert on. page.goto follows the redirect chain, so
 * the first hit to a new route subdomain SSOs silently; every navigation goes
 * through gotoStable (ERR_NETWORK_CHANGED retry).
 */
export function openRoute(page: Page, key: RouteKey, subpath = "/"): Promise<Response | null> {
  return gotoStable(page, routeUrl(key) + subpath, { waitUntil: "domcontentloaded" });
}

/**
 * Read the Envoy failure detail (%RESPONSE_CODE_DETAILS%) shown on the
 * upstream error page, e.g. upstream_reset_before_response_started{...}.
 */
export async function upstreamErrorText(page: Page): Promise<string> {
  const text = await page.getByText(/^Error Text: /).innerText();
  return text.replace(/^Error Text: /, "");
}

/**
 * Expected user-visible outcome of an upstream 503 local reply: statusText =
 * Envoy %RESPONSE_CODE_DETAILS% (read from the page), pageText = copy the
 * rendered error page must show. Pomerium picks the upstream error page by
 * Envoy response flag, so its copy also shows that Envoy flagged the failure
 * as an upstream one. Structural tokens only (no OpenSSL error codes), so envoy
 * upgrades in the pomerium/pomerium:main image don't break the suite. The
 * values below were pinned from an actual run; see the README behavior
 * gotchas for the observed strings.
 */
export interface UpstreamErrorExpectations {
  statusText: RegExp;
  pageText: RegExp;
}

/**
 * The upstream's cert chain can't be verified (untrusted / unrelated CA): the
 * handshake fails with a TLS_error detail (flag UF =
 * UpstreamConnectionFailure), and the branded "Web Server is down" upstream
 * error page renders.
 */
export const TLS_UNTRUSTED_CA: UpstreamErrorExpectations = {
  statusText: /^upstream_reset_before_response_started\{(remote_)?connection_failure\|TLS_error/,
  pageText: /web server is down/i,
};

/**
 * The chain verifies but the verification name is not on the served cert's
 * SAN: Envoy's SAN matcher rejects the handshake (flag UF) with a detail
 * naming the SAN matcher, and the branded "Web Server is down" upstream error
 * page renders.
 */
export const TLS_SAN_MISMATCH: UpstreamErrorExpectations = {
  statusText:
    /^upstream_reset_before_response_started\{(remote_)?connection_failure\|TLS_error.*SAN_matcher/,
  pageText: /web server is down/i,
};

/**
 * An ESTABLISHED upstream connection is dropped instead of the handshake
 * failing: an mTLS upstream requiring a client cert under TLS 1.3 (its
 * certificate_required alert arrives after the client considers the handshake
 * complete) or Envoy refusing a server-initiated renegotiation. Plain
 * connection_termination with no TLS_error detail (flag UC =
 * UpstreamConnectionTermination); the "Web Server is down" page renders.
 */
export const UPSTREAM_TERMINATED: UpstreamErrorExpectations = {
  statusText: /^upstream_reset_before_response_started\{connection_termination/,
  pageText: /web server is down/i,
};
