# E2E Acceptance Testing Makefile

.PHONY: help deps up down bench test test-suite-routing test-suite-http3 test-mode-headed test-mode-debug test-suite-authn test-suite-authz test-suite-headers test-headed test-debug test-authn test-authz test-headers test-go logs status report artifacts clean deps-mcp test-mcp test-mcp-headed deps-downstream-mtls test-downstream-mtls test-downstream-mtls-headed deps-upstream-tls test-upstream-tls test-upstream-tls-headed

COMPOSE_PROJECT ?= acceptance
# Deployment topology: "single" (all services in one container) or "multi"
# (proxy, authenticate, authorize and databroker split, Postgres storage).
DEPLOYMENT ?= single
# Authenticate flow: "stateful" or "stateless". Exported so that both compose
# (DEBUG_FORCE_AUTHENTICATE_FLOW) and the Playwright tests see it.
AUTHENTICATE_FLOW ?= stateful
export AUTHENTICATE_FLOW
export DEPLOYMENT
ifeq ($(DEPLOYMENT),multi)
COMPOSE_FILES ?= -f docker-compose.yml -f docker-compose.multi.yml
else ifeq ($(DEPLOYMENT),single)
COMPOSE_FILES ?= -f docker-compose.yml
else
$(error DEPLOYMENT must be "single" or "multi", got "$(DEPLOYMENT)")
endif
ifeq ($(filter $(AUTHENTICATE_FLOW),stateful stateless),)
$(error AUTHENTICATE_FLOW must be "stateful" or "stateless", got "$(AUTHENTICATE_FLOW)")
endif
BROWSER_DIR ?= browser
MCP_DIR ?= suites/mcp
DOWNSTREAM_MTLS_DIR ?= suites/downstream-mtls
UPSTREAM_TLS_DIR ?= suites/upstream-tls
ARTIFACTS_DIR ?= artifacts

COMPOSE := docker compose $(COMPOSE_FILES) -p $(COMPOSE_PROJECT)

export COMPOSE_PROJECT_NAME := $(COMPOSE_PROJECT)

help:
	@echo "Acceptance test targets:"
	@echo "  make deps         - Install npm deps and Playwright browser"
	@echo "  make up           - Start the test stack"
	@echo "  make test              - Run all Playwright tests (headless)"
	@echo "  make test-mode-headed  - Run tests with a visible browser"
	@echo "  make test-mode-debug   - Run tests in debug mode"
	@echo "  make test-suite-authn  - Run authn tests"
	@echo "  make test-suite-authz  - Run authz tests"
	@echo "  make test-suite-headers  - Run headers tests"
	@echo "  make test-suite-routing  - Run routing tests"
	@echo "  make test-suite-http3    - Run HTTP/3 tests"
	@echo "  make bench        - Run the Go request benchmarks against the stack"
	@echo "  make down         - Stop the stack"
	@echo "  make logs         - Tail container logs"
	@echo "  make status       - Show container and health status"
	@echo "  make report       - Show Playwright report"
	@echo "  make artifacts    - Collect artifacts"
	@echo "  make clean        - Stop stack and remove artifacts"
	@echo ""
	@echo "Stack variants (pass to up/test targets; down removes either):"
	@echo "  DEPLOYMENT=single|multi            (default: single)"
	@echo "  AUTHENTICATE_FLOW=stateful|stateless (default: stateful)"
	@echo ""
	@echo "MCP suite (testcontainers, self-contained - does NOT use the compose stack):"
	@echo "  make deps-mcp        - Install MCP suite deps + Chromium"
	@echo "  make test-mcp        - Run the container-based MCP e2e suite (headless)"
	@echo "  make test-mcp-headed - Run the MCP e2e suite with a visible browser"
	@echo ""
	@echo "Downstream mTLS suite (testcontainers, self-contained - does NOT use the compose stack):"
	@echo "  make deps-downstream-mtls        - Install suite deps + Chromium, refresh pomerium image"
	@echo "  make test-downstream-mtls        - Run the downstream mTLS e2e suite (headless)"
	@echo "  make test-downstream-mtls-headed - Run it with a visible browser"
	@echo ""
	@echo "Upstream TLS suite (testcontainers, self-contained - does NOT use the compose stack):"
	@echo "  make deps-upstream-tls        - Install suite deps + Chromium, refresh pomerium image"
	@echo "  make test-upstream-tls        - Run the upstream TLS/mTLS e2e suite (headless)"
	@echo "  make test-upstream-tls-headed - Run it with a visible browser"
	@echo ""
	@echo "Aliases: test-headed, test-debug, test-authn, test-authz, test-headers"

# Dependencies
deps:
	cd $(BROWSER_DIR) && npm ci
	cd $(BROWSER_DIR) && npx playwright install chromium

# Start the test stack
up:
	$(COMPOSE) up -d --build --wait --remove-orphans

# Stop the test stack
down:
	$(COMPOSE) down -v --remove-orphans

# Run all tests (headless)
test: up
	cd $(BROWSER_DIR) && npm test

# Run tests with browser visible
test-mode-headed: up
	cd $(BROWSER_DIR) && npm run test:headed

# Run tests in debug mode
test-mode-debug: up
	cd $(BROWSER_DIR) && npm run test:debug

# Run specific test suites
test-suite-authn: up
	cd $(BROWSER_DIR) && npm run test:authn

test-suite-authz: up
	cd $(BROWSER_DIR) && npm run test:authz

test-suite-headers: up
	cd $(BROWSER_DIR) && npm run test:headers

test-suite-routing: up
	cd $(BROWSER_DIR) && npm run test:routing

test-suite-http3: up
	cd $(BROWSER_DIR) && npm run test:http3

# Request latency benchmarks (Go). Logs in through Keycloak once, then
# measures logged-in and logged-out requests.
bench: up
	go test -tags=acceptance -run '^$$' -bench . -benchmem .

# Backward-compatible aliases
test-headed: test-mode-headed
test-debug: test-mode-debug
test-authn: test-suite-authn
test-authz: test-suite-authz
test-headers: test-suite-headers

# Run tests via Go test wrapper
test-go: up
	go tool gotestsum --packages="./..." -- -tags=acceptance -v -timeout=20m

# ---------------------------------------------------------------------------
# Downstream mTLS e2e suite (internal/acceptance/suites/downstream-mtls):
# testcontainers-based and entirely self-contained - it boots its own Keycloak
# + upstream + Pomerium (official image) and does NOT use the compose stack
# above. Do not run `make up` and `make test-downstream-mtls` at the same
# time: both bind host ports 8443/8080.
# ---------------------------------------------------------------------------
deps-downstream-mtls:
	$(MAKE) -C $(DOWNSTREAM_MTLS_DIR) deps

test-downstream-mtls:
	$(MAKE) -C $(DOWNSTREAM_MTLS_DIR) test

test-downstream-mtls-headed:
	$(MAKE) -C $(DOWNSTREAM_MTLS_DIR) test-headed

# ---------------------------------------------------------------------------
# Upstream TLS/mTLS e2e suite (internal/acceptance/suites/upstream-tls):
# testcontainers-based and entirely self-contained - it boots its own Keycloak
# + upstreams (verify + Node TLS/mTLS echo servers) + Pomerium (official image)
# and does NOT use the compose stack above. Do not run `make up` and
# `make test-upstream-tls` at the same time: both bind host ports 8443/8080.
# ---------------------------------------------------------------------------
deps-upstream-tls:
	$(MAKE) -C $(UPSTREAM_TLS_DIR) deps

test-upstream-tls:
	$(MAKE) -C $(UPSTREAM_TLS_DIR) test

test-upstream-tls-headed:
	$(MAKE) -C $(UPSTREAM_TLS_DIR) test-headed

# View container logs
logs:
	$(COMPOSE) logs -f

# Collect test artifacts
artifacts:
	./scripts/collect-artifacts.sh

# View Playwright report
report:
	cd $(BROWSER_DIR) && npm run report

# Clean up everything
clean: down
	rm -rf $(ARTIFACTS_DIR)/*

# Check stack status
status:
	@echo "=== Container Status ==="
	$(COMPOSE) ps
	@echo ""
	@echo "=== Health Checks ==="
	@curl -sf http://keycloak.localhost.pomerium.io:8080/health/ready && echo "Keycloak: healthy" || echo "Keycloak: unhealthy"
	@curl -sfk https://authenticate.localhost.pomerium.io:8443/healthz && echo "Pomerium: healthy" || echo "Pomerium: unhealthy"
	@curl -sf http://localhost:8000/ > /dev/null && echo "Upstream: healthy" || echo "Upstream: unhealthy"
	@curl -sf http://localhost:8081/health > /dev/null && echo "WebSocket: healthy" || echo "WebSocket: unhealthy"

# ---------------------------------------------------------------------------
# MCP e2e suite (internal/acceptance/mcp): testcontainers-based and entirely
# self-contained - it boots its own Keycloak + upstream + Pomerium and does NOT
# use the compose stack above. Do not run `make up` and `make test-mcp` at the
# same time: both bind host ports 8443/8080.
# ---------------------------------------------------------------------------
deps-mcp:
	$(MAKE) -C $(MCP_DIR) deps

test-mcp:
	$(MAKE) -C $(MCP_DIR) test

test-mcp-headed:
	$(MAKE) -C $(MCP_DIR) test-headed
