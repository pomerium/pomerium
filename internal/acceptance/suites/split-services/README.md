# Split-Services Packaged Deployment Smoke Suite

Verifies the built Pomerium container image running as four separate services
(`databroker`, `authorize`, `authenticate`, `proxy`) backed by PostgreSQL and
Keycloak, with `pomerium health` container healthchecks and verified identity
forwarded to `pomerium/verify`.

Run via `make test` (builds the local image via `make image`, boots the Docker
Compose stack, runs Playwright, and tears down). Direct `npx playwright test`
runs require `make image` and `docker compose up -d --wait` first.
