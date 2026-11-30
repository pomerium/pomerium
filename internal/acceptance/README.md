# E2E Acceptance Harness (Operator Guide)

This harness runs real Keycloak + Playwright against Pomerium to validate the critical auth path (authn, authz, cookies, headers, WebSocket/CORS, and reserved endpoints).

## Source of truth

- `internal/acceptance/docker-compose.yml`: service topology and health checks.
- `internal/acceptance/docker-compose.multi.yml`: override for the split-service deployment (see [Stack variants](#stack-variants)).
- `internal/acceptance/pomerium/config.yaml`: routes, policies, headers, and mTLS config.
- `internal/acceptance/keycloak/realm.json`: IdP realm, clients, mappers, and token lifetimes.
- `internal/acceptance/fixtures/users.json`: test users (used by tests and `seed-keycloak.sh`).
- `internal/acceptance/browser/fixtures/test-data.ts`: URLs, routes, timeouts.
- `internal/acceptance/browser/tests/`: test suites (authn/authz/headers).
- `internal/acceptance/scripts/`: operational scripts (seed, certs, wait, artifacts).
- `internal/acceptance/ws-server/`: WebSocket echo server used in WS tests.

## Prerequisites (local)

- Docker + Docker Compose
- Node (see `.tool-versions` or `internal/acceptance/browser/package.json`)
- `jq` (only needed if running `scripts/seed-keycloak.sh` directly on the host)

The `*.localhost.pomerium.io` domains resolve to `127.0.0.1` via public DNS, so no `/etc/hosts` entries are required.

## Quick start

```bash
# From internal/acceptance
make deps
make test
```

`make test` starts the stack, waits for readiness, seeds users, and runs Playwright.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    GitHub Actions Runner                     │
│                                                             │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐  │
│  │  Playwright  │───▶│   Pomerium   │───▶│   Keycloak   │  │
│  │ Test Runner  │    │  (from src)  │◀───│    (IdP)     │  │
│  └──────────────┘    └──────────────┘    └──────────────┘  │
│         │                   │                               │
│         │                   ▼                               │
│         │            ┌──────────────┐                       │
│         └───────────▶│   Upstream   │                       │
│     validate cookies │ (verify app) │                       │
│     redirects,headers└──────────────┘                       │
└─────────────────────────────────────────────────────────────┘
```

## Common operations

```bash
# Start/stop the stack
make up
make down

# Wait for services (optional; compose uses health checks)
make wait

# Run tests
make test
make test-mode-headed
make test-mode-debug
make test-suite-authn
make test-suite-authz
make test-suite-headers
make test-suite-routing
make test-suite-http3
# Legacy aliases still work: `make test-headed`, `make test-debug`, `make test-authn`, `make test-authz`, `make test-headers`.

# Reports and artifacts
make report
make artifacts

# Logs and status
make logs
make status
```

## Stack variants

The stack runs in four variants, picked with two variables that every target
accepts (CI runs all four):

| Variable | Values | Default |
|---|---|---|
| `DEPLOYMENT` | `single`: all Pomerium services in one container. `multi`: proxy, authenticate, authorize and databroker in separate containers, talking over TLS gRPC, with Postgres storage. | `single` |
| `AUTHENTICATE_FLOW` | `stateful` or `stateless` (passed to Pomerium as `DEBUG_FORCE_AUTHENTICATE_FLOW`) | `stateful` |

```bash
make test DEPLOYMENT=multi AUTHENTICATE_FLOW=stateless
make down   # removes the containers of either deployment
```

`AUTHENTICATE_FLOW` is also read by the tests whose expectations differ
between flows (`tests/authn/route-sessions.spec.ts`).

## HTTP/3

Pomerium serves HTTP/3 (QUIC on UDP 8443) next to HTTP/1.1 and HTTP/2. The
Playwright `chromium` project disables QUIC so that every other test runs over
TCP. The `http3` project runs `tests/http3/` with Chromium forced onto QUIC for
the Pomerium origins, and those tests assert that each response came over
`h3`.

## Benchmarks

`make bench` runs Go benchmarks (`benchmark_test.go`) against the stack:
request latency for a signed-in user and for a signed-out user (who gets a
sign-in redirect).

## Configuration and fixtures

- Edit user data in `internal/acceptance/fixtures/users.json`.
- Update policies and routes in `internal/acceptance/pomerium/config.yaml`.
- Update Keycloak token lifetimes or mappers in `internal/acceptance/keycloak/realm.json`.
- Update URLs and timeouts in `internal/acceptance/browser/fixtures/test-data.ts`.

## CI

Workflow lives in `.github/workflows/acceptance.yaml` and installs Node, Go, and Playwright dependencies. The browser harness runs once per [stack variant](#stack-variants). Artifacts are collected under `internal/acceptance/artifacts/`.

## Troubleshooting

- Services unhealthy: `make status` then `make logs`.
- Auth redirects fail: verify DNS resolves `*.localhost.pomerium.io` to 127.0.0.1 and check cert generation in `internal/acceptance/certs/`.
- Playwright output: `make report`.
