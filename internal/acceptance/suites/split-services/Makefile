# Container-based Pomerium split-services packaged deployment smoke suite.
# Boots PostgreSQL, Keycloak, verify upstream, and four Pomerium containers
# (databroker, authorize, authenticate, proxy) built from the current source.

.PHONY: help deps image test clean

include ../image.mk

help:
	@echo "Pomerium split-services e2e targets:"
	@echo "  make deps   - npm ci + install Playwright Chromium"
	@echo "  make image  - build the pomerium image from the current source"
	@echo "  make test   - run the suite headless (boots & tears down containers)"
	@echo "  make clean  - remove generated certs and test artifacts"

deps:
	cd .. && npm ci
	npx playwright install chromium

test: image
	@set -e; \
	trap 'docker compose down -v' EXIT; \
	docker compose up -d --wait; \
	npx playwright test

clean:
	docker compose down -v 2>/dev/null || true
	rm -rf .certs test-results playwright-report results.json
