# Container-based Pomerium upstream TLS/mTLS e2e suite.
# testcontainers + real Keycloak + a first-party Node TLS/mTLS echo upstream,
# against a pomerium container built from the current source.

.PHONY: help deps image test test-headed test-debug clean

include ../image.mk

help:
	@echo "Pomerium upstream TLS/mTLS e2e targets:"
	@echo "  make deps         - npm ci + install Playwright Chromium"
	@echo "  make image        - build the pomerium image from the current source"
	@echo "  make test         - run the suite headless (boots & tears down containers)"
	@echo "  make test-headed  - run with a visible browser"
	@echo "  make test-debug   - run with the Playwright inspector"
	@echo "  make clean        - remove generated certs, configs and test artifacts"

# testcontainers only pulls images that are missing locally, so `deps` also
# refreshes a POMERIUM_IMAGE override.
deps:
	cd .. && npm ci
	npx playwright install chromium
ifneq ($(POMERIUM_IMAGE),$(POMERIUM_SOURCE_IMAGE))
	docker pull $(POMERIUM_IMAGE)
endif

test: image
	npx playwright test

test-headed: image
	npx playwright test --headed

test-debug: image
	npx playwright test --debug

clean:
	rm -rf .certs .gen .auth test-results playwright-report results.json
