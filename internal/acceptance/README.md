# Browser acceptance tests

These tests check self-hosted Pomerium Core the way a person uses it: the right person reaches the right application with the right identity, and access ends when it should. A real browser signs in through Keycloak to Pomerium built from this source tree.

## Run

You need Docker with Compose, and Node (see `.tool-versions`). The `*.localhost.pomerium.io` names resolve to `127.0.0.1` in public DNS.

```bash
make deps
make test
```

`make test` starts the stack and leaves it running. `make down` removes it. `make help` lists the other targets. The stack uses host ports 8080, 8081, and 8443 to 8445.

To run Playwright directly against a running stack:

```bash
make up
cd browser
npx playwright test tests/authz
```

The policy reload test writes a new configuration into its container. If you started the stack with another `COMPOSE_PROJECT`, export the same value before you run Playwright directly.

## Principles

- Sign in through Keycloak in a browser. Use direct APIs only for setup and for independent observation.
- Assert what the application received, not only what the browser shows. The applications in `ws-server` report each request they get. A test for a denial also sends an allowed request, so an empty report cannot pass.
- Give each test its own browser context. A test that changes a person uses the `newPerson` fixture.
- Tag a test `@serial` if it changes something that the whole stack shares.
- Never print cookie values, tokens, or assertions.

## Layout

- `docker-compose.yml`: the stack. `pomerium` serves most tests, `pomerium-reload` has its policy changed while it runs, and `pomerium-session` has short sessions.
- `pomerium/`: the configuration of each instance.
- `keycloak/`: the imported realm and people.
- `ws-server/`: the applications behind Pomerium.
- `browser/`: the Playwright tests, fixtures, and helpers.
- `suites/`: separate MCP and TLS suites. They start their own containers on the same ports, so run `make down` first.

`.github/workflows/acceptance.yaml` runs everything in CI. Add each new spec to `browser/fixtures/feature-map.json`, which the CI summary reads.

## Troubleshooting

`make status` and `make logs` show the stack. `make report` opens the last Playwright report. Local failures keep a trace.
