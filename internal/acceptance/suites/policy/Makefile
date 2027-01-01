# Access decisions through real sign-in, two replicas and a shared databroker.

SCENARIO ?= group-removal
RULES ?= ppl
OUT ?= .gen/results
RELEASE ?= pomerium/pomerium:v0.34.4
export GEN ?= ./.gen

include ../image.mk

COMPOSE := docker compose
ARCH := $(shell docker version --format '{{.Server.Arch}}')

.PHONY: help deps tools up down test judge migrate

help:
	@echo "Pomerium access policy e2e targets:"
	@echo "  make judge    - every journey against POMERIUM_IMAGE (RULES=\"ppl cel\", OUT=dir)"
	@echo "  make migrate  - upgrade and roll back with people signed in (NEXT= image, RULES=cel to save CEL too)"
	@echo "  make test     - group removal and a security key, in a real browser"
	@echo "  make image    - build the pomerium image from the current source"
	@echo "  make up       - start a deployment and leave it running (SCENARIO=, RULES=)"
	@echo "  make down     - remove it"

deps:
	cd .. && npm ci
	npx playwright install chromium

tools:
	mkdir -p $(GEN)/certs
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -o $(GEN)/recorder ./cmd/recorder
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -o $(GEN)/traffic-linux ./cmd/traffic
	go build -o $(GEN)/traffic ./cmd/traffic

up: tools
	$(GEN)/traffic config -scenario scenarios/$(SCENARIO).yaml -language $(RULES)
	$(COMPOSE) up -d --wait --quiet-pull postgres keycloak databroker authenticate authorize-a authorize-b proxy-a proxy-b recorder

down:
	$(COMPOSE) down -v --remove-orphans

test: image
	for s in group-removal device; do \
		$(MAKE) up SCENARIO=$$s && npx playwright test $$s || code=1; $(MAKE) down; \
	done; exit $$code

judge: image
	./judge.sh $(POMERIUM_IMAGE) $(abspath $(OUT)) $(RULES)

migrate:
	./run.sh 1 $(RELEASE) ppl group-removal migrate -next $(NEXT) $(if $(filter cel,$(RULES)),-cel)
