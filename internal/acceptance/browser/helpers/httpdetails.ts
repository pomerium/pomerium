/**
 * Helpers for the httpdetails upstream (mendhak/http-https-echo), which
 * answers every request with a JSON description of what it received.
 */

import { APIResponse, expect } from "@playwright/test";

/** The parts of the httpdetails response the tests use. */
export interface HttpDetails {
  path: string;
  /** Request headers as received by the upstream, names lower-cased. */
  headers: Record<string, string>;
  /** Parsed query string. */
  query: Record<string, string>;
  /** "http" or "https", as seen by the upstream. */
  protocol: string;
  os: {
    /** Container hostname, which tells the load balanced backends apart. */
    hostname: string;
  };
}

/** Expect a 200 from httpdetails and return the parsed body. */
export async function expectHttpDetails(response: APIResponse): Promise<HttpDetails> {
  expect(
    response.status(),
    `expected 200 from httpdetails, got ${response.status()}: ${await response.text()}`
  ).toBe(200);
  return (await response.json()) as HttpDetails;
}

/** HTTP status Pomerium returns for a missing or untrusted client certificate. */
export const statusInvalidClientCertificate = 495;
