# Unified Makefile (PR2.5, dx/first-sight-onboarding-polish).
#
# Upstream build.sh / dev.sh / scripts/verify.sh are untouched: every target
# here is additive and wraps the same commands the docs describe, so a fresh
# clone has one obvious entry point.
#
#   make help         list targets
#   make pep-verify   60-second standalone PEP verification (zero .env needed)
#   make docker-build build every image the full stack needs
#   make test-unit    the Go unit suites that must stay green

SHELL := /bin/bash
GO ?= go
PEP_IMAGE ?= rhodawk-pep:local

.PHONY: help pep-build pep-verify stage1-verify docker-build build build-full test-unit test-docker

help: ## show this help
	@awk 'BEGIN { FS = ":.*?## " } /^[a-zA-Z0-9_-]+:.*?## / { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## go build ./... (all Go packages, default build tag)
	$(GO) build ./...

build-full: ## build web/ static export into server/webui/dist, then go build -tags embedui ./... (single-binary release build)
	cd web && npm ci && npm run build:static
	rm -rf server/webui/dist
	mkdir -p server/webui/dist
	cp -r web/out/. server/webui/dist/
	$(GO) build -tags embedui ./...

pep-build: ## build the vendored 3-plane PEP image (rhodawk-pep:local) from pep/
	docker build -f pep/docker/Dockerfile.proxy -t $(PEP_IMAGE) pep

pep-verify: ## standalone PEP verification: build + boot pep/docker-compose.yml, audit/tamper/chaos checks (zero .env needed)
	bash scripts/verify_pep_standalone.sh

stage1-verify: ## Stage 1 live containment gate: build images, boot a sealed per-task PEP + egress proxy, prove zero-leak 3-plane containment and audit verification (zero .env needed)
	bash scripts/verify_stage1_live.sh

docker-build: ## build artex, artex-runner, artex-worker (profiled), artex-egress-proxy (profiled) and pep images
	docker build -t artex:local .
	docker build -f Dockerfile.runner -t artex-runner:local .
	docker build -f Dockerfile.worker -t artex-worker:local .
	docker build -f Dockerfile.egress-proxy -t artex-egress-proxy:local .
	$(MAKE) pep-build

test-unit: ## go test ./server/... ./sandbox/... ./traffic/... -count=1
	$(GO) test ./server/... ./sandbox/... ./traffic/... -count=1

test-docker: ## ARTEX_SANDBOX_DOCKER_TEST=1 go test ./sandbox/... -v -count=1 (needs a real Docker daemon)
	ARTEX_SANDBOX_DOCKER_TEST=1 $(GO) test ./sandbox/... -v -count=1
