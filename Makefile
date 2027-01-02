# Makefile for xKey Desktop GUI
# Wails v2 desktop application with Svelte 4 + TypeScript + TailwindCSS frontend

# ==============================================================================
# Configuration
# ==============================================================================

# Builds never resolve through a workspace: modules come from Gitea tags
# (dependency-resolution.md §2). Immunizes against stray go.work files.
export GOWORK=off

# go_tags: the one GO_BUILD_TAGS join (scripts/go-build-tags.mk).
include scripts/go-build-tags.mk

# Tool pins: the base image and every tool version (scripts/tool-pins.sh), the
# same file the devcontainer Dockerfile sources.
TOOL_PINS := scripts/tool-pins.sh
include $(TOOL_PINS)

# Version management: this repository's VERSION file.
VERSION := $(shell cat VERSION 2>/dev/null || echo "0.0.1-alpha")
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")

# Go module path, read from go.mod, and the package ldflags inject into.
MODULE := $(shell awk '/^module /{print $$2; exit}' go.mod)
LDFLAGS_PKG := $(MODULE)/cmd/xkey/cmd
LDFLAGS := -X $(LDFLAGS_PKG).Version=$(VERSION) \
           -X $(LDFLAGS_PKG).Commit=$(GIT_COMMIT) \
           -X $(LDFLAGS_PKG).Date=$(BUILD_DATE)

# Build tags:
#   production  - required by Wails v2 for a working GUI binary
#   ble         - enables real BLE transport (requires BlueZ/D-Bus)
#   pkcs11      - enables PKCS#11/HSM support (requires pkcs11 C headers)
#   codec_json  - enables JSON codec for go-qrdb (required for TPM blob store)
#   webkit2_41  - use webkit2gtk-4.1 (Ubuntu 24.04+ dropped 4.0)
# Auto-detect: use webkit2_41 only if 4.0 is not available
WEBKIT_TAG := $(shell pkg-config --exists webkit2gtk-4.0 2>/dev/null && echo "" || echo " webkit2_41")

# Optional features (handbook conventions/build-tags.md). Every feature is
# compiled in by default; opt out with WITH_X=0. build-full sets every toggle
# in FEATURE_TOGGLES to 1 and build-minimal every one to 0.
WITH_PKCS11 ?= 1
ifeq ($(WITH_PKCS11),0)
  PKCS11_TAG :=
else
  PKCS11_TAG := pkcs11
endif

# Object-storage (go-objstore) cloud backends for the embedded qrdb datastore.
# Tag names match go-objstore.
WITH_AWS_S3        ?= 1
WITH_MINIO         ?= 1
WITH_GCP_STORAGE   ?= 1
WITH_AZURE_BLOB    ?= 1
WITH_GLACIER       ?= 1
WITH_AZURE_ARCHIVE ?= 1
FEATURE_TOGGLES := WITH_PKCS11 WITH_AWS_S3 WITH_MINIO WITH_GCP_STORAGE \
	WITH_AZURE_BLOB WITH_GLACIER WITH_AZURE_ARCHIVE

# Provider umbrellas: unset by default. WITH_AWS=0 (or 1) sets the provider's
# whole object-storage family, overriding the individual toggles.
WITH_AWS   ?=
WITH_GCP   ?=
WITH_AZURE ?=
ifneq ($(WITH_AWS),)
  WITH_AWS_S3 := $(WITH_AWS)
  WITH_GLACIER := $(WITH_AWS)
endif
ifneq ($(WITH_GCP),)
  WITH_GCP_STORAGE := $(WITH_GCP)
endif
ifneq ($(WITH_AZURE),)
  WITH_AZURE_BLOB := $(WITH_AZURE)
  WITH_AZURE_ARCHIVE := $(WITH_AZURE)
endif
OBJSTORE_TAGS :=
ifeq ($(WITH_AWS_S3),1)
  OBJSTORE_TAGS += awss3
endif
ifeq ($(WITH_MINIO),1)
  OBJSTORE_TAGS += minio
endif
ifeq ($(WITH_GCP_STORAGE),1)
  OBJSTORE_TAGS += gcpstorage
endif
ifeq ($(WITH_AZURE_BLOB),1)
  OBJSTORE_TAGS += azureblob
endif
ifeq ($(WITH_GLACIER),1)
  OBJSTORE_TAGS += glacier
endif
ifeq ($(WITH_AZURE_ARCHIVE),1)
  OBJSTORE_TAGS += azurearchive
endif

# ble and usb are the phone's BLE and USB (AOA) transports. The root
# Makefile reads this list through print-build-tags, so it is the only one.
BUILD_TAGS := ble usb production codec_json $(PKCS11_TAG)$(WEBKIT_TAG) $(OBJSTORE_TAGS)

# Development tags: exclude "production" because the Wails CLI injects the
# "dev" tag automatically during `wails dev`, and wails's internal app
# package has separate files guarded by //go:build dev and //go:build
# production that each declare App.Run and CreateApp. Including both tags
# produces "method App.Run already declared" at link time.
DEV_TAGS := ble usb codec_json $(PKCS11_TAG)$(WEBKIT_TAG) $(OBJSTORE_TAGS)

# Unit test tags: exclude "ble" so BLE stub is used (fast, no hardware).
# The ble tag enables real bluetooth.DefaultAdapter.Enable() which blocks
# ~25s on machines without BLE hardware. Integration tests use BUILD_TAGS
# (with ble) for real hardware testing in the devcontainer.
# Note: PKCS#11 is included in test tags since it doesn't require hardware for unit tests.
# tpm_simulator runs the TPM tests on the in-process simulator (no device).
TEST_TAGS := production codec_json tpm_simulator $(PKCS11_TAG)$(WEBKIT_TAG) $(OBJSTORE_TAGS)

# Go parameters
GO := go
GOBUILD := $(GO) build -buildvcs=false -tags "$(call go_tags,$(BUILD_TAGS))" -ldflags "$(LDFLAGS)"
GOCLEAN := $(GO) clean
GOTEST := $(GO) test -tags "$(call go_tags,$(TEST_TAGS))"
GOVET := $(GO) vet -tags "$(BUILD_TAGS)"
GOFMT := gofmt

# Project structure
PROJECT_ROOT := $(CURDIR)
FRONTEND_DIR := $(PROJECT_ROOT)/frontend

# Build artifacts
BUILD_DIR := build
# The xkey binary goes to build/bin/ (overridable via `make BIN_DIR=...`);
# coverage and benchmark artefacts stay under BUILD_DIR.
BIN_DIR ?= build/bin
COVERAGE_DIR := $(BUILD_DIR)/coverage

# Docker builder image — all CGO deps (webkit, libusb, bluetooth, Node.js)
# are baked in so builds work on any machine with Docker.
BUILDER_IMAGE := go-xkey-builder:latest

# Tool binaries
WAILS := $(shell command -v wails 2>/dev/null)
NPM := $(shell command -v npm 2>/dev/null)
GOLANGCI_LINT := $(shell command -v golangci-lint 2>/dev/null || echo "$(HOME)/go/bin/golangci-lint")

# Frontend tool paths — invoke via node directly to avoid Node.js ESM symlink
# resolution bugs in .bin/ shims (affects Node 24.13+).
VITE := node $(FRONTEND_DIR)/node_modules/vite/bin/vite.js
SVELTE_CHECK := node $(FRONTEND_DIR)/node_modules/svelte-check/bin/svelte-check
VITEST := node $(FRONTEND_DIR)/node_modules/vitest/vitest.mjs

# Test configuration
TEST_FLAGS := -v -race
COVERAGE_FILE := $(COVERAGE_DIR)/coverage.out
COVERAGE_HTML := $(COVERAGE_DIR)/coverage.html
COVERAGE_THRESHOLD ?= 90

# Integration test flags include tpm_simulator so the in-process TPM
# simulator (CGO, MS TPM reference implementation) is available for tests.
# This is NOT included in BUILD_TAGS because it requires OpenSSL headers.
INTEGRATION_TEST_FLAGS := -v -tags="integration linux tpm_simulator $(BUILD_TAGS)"

# Export the production tag set for tests that build the CLI binary
# themselves (test/integration buildBinary). Without it the test-built
# binary lacks codec_json and the go-codec based DAOs fail at runtime.
# The CLI-under-test has exactly the released tag set, without
# tpm_simulator: no xkey flag or setting selects the in-memory TPM
# simulator, so the CLI tests reach a software TPM through swtpm, named by
# its socket path or tcp:// address.
export XKEY_CLI_BUILD_TAGS := $(BUILD_TAGS)

# Color output (ANSI escape codes)
RESET := \033[0m
BOLD := \033[1m
RED := \033[31m
GREEN := \033[32m
YELLOW := \033[33m
BLUE := \033[34m
CYAN := \033[36m

# ==============================================================================
# Default Target
# ==============================================================================

.DEFAULT_GOAL := build

# ==============================================================================
# Primary Build Targets
# ==============================================================================

.PHONY: build build-docker build-native
## build: Build xkey (build-docker; build-native inside the toolchain image, XKEY_NATIVE_BUILD=1)
# The toolchain image (build/docker/devcontainer/Dockerfile) sets
# XKEY_NATIVE_BUILD=1: it has the CGO headers but no Docker daemon and no
# Node.js, so CI's `make build` compiles natively against the frontend/dist
# the job built on the runner first (make frontend-build; frontend/dist is
# never committed). A developer's `make build` keeps the Docker builder.
ifeq ($(XKEY_NATIVE_BUILD),1)
build: build-native
else
build: build-docker
endif

## build-docker: Build the xkey binary with embedded frontend (GUI + CLI in one)
## Uses Docker to ensure all CGO dependencies (webkit, libusb, bluetooth) are available.
build-docker: builder-image
	@echo "$(CYAN)$(BOLD)Building xKey frontend...$(RESET)"
	@docker run --rm \
		-v $(PROJECT_ROOT):/workspace:cached \
		-w /workspace/frontend \
		$(BUILDER_IMAGE) \
		bash -c "npm ci --silent && node ./node_modules/vite/bin/vite.js build"
	@echo "$(CYAN)$(BOLD)Building browser extension...$(RESET)"
	@docker run --rm \
		-v $(PROJECT_ROOT):/workspace:cached \
		-w /workspace/extension \
		$(BUILDER_IMAGE) \
		bash -c "set -e && rm -rf node_modules && npm ci --silent && node node_modules/typescript/lib/tsc.js && cp manifest.json dist/ && cp src/popup.html dist/ && mkdir -p dist/icons && (cp -r src/icons/* dist/icons/ 2>/dev/null || true)"
	@echo "$(CYAN)$(BOLD)Building xKey binary...$(RESET)"
	@mkdir -p $(BIN_DIR)
	@docker run --rm \
		-v $(PROJECT_ROOT):/workspace:cached \
		-w /workspace \
		$(BUILDER_IMAGE) \
		bash -c "CGO_ENABLED=1 go build -buildvcs=false -tags '$(BUILD_TAGS)' -ldflags '$(LDFLAGS)' -o $(BIN_DIR)/xkey ./cmd/xkey"
	@echo "$(GREEN)Binary built: $(BIN_DIR)/xkey$(RESET)"
	@echo "$(GREEN)  Run with GUI:  ./$(BIN_DIR)/xkey$(RESET)"
	@echo "$(GREEN)  Run as CLI:    ./$(BIN_DIR)/xkey --no-gui$(RESET)"

.PHONY: print-build-tags
## print-build-tags: Print the production build tags (the root Makefile builds xkey with them)
print-build-tags:
	$(info $(BUILD_TAGS))

.PHONY: print-test-tags
## print-test-tags: Print the unit-test build tags (nightly.yml's FIPS job tests with them)
print-test-tags:
	$(info $(call go_tags,$(TEST_TAGS)))

.PHONY: print-test-pkgs
## print-test-pkgs: Print UNIT_TEST_PKGS, CI's unit-test package set (scripts/ci-test-shard.sh splits it into shards; nightly.yml's FIPS job tests it)
print-test-pkgs:
	$(info $(UNIT_TEST_PKGS))

.PHONY: print-test-exempt-pkgs
## print-test-exempt-pkgs: Print GO_TEST_EXEMPT_PKGS (the tested packages the unit-test shards leave out; scripts/assert-tests-in-ci.sh)
print-test-exempt-pkgs:
	$(info $(GO_TEST_EXEMPT_PKGS))

.PHONY: print-coverage-threshold
## print-coverage-threshold: Print COVERAGE_THRESHOLD (CI's xkey coverage gate reads it)
print-coverage-threshold:
	@echo $(COVERAGE_THRESHOLD)

.PHONY: builder-image
## builder-image: Build the Docker builder image with all CGO dependencies
builder-image:
	@echo "$(CYAN)$(BOLD)Building builder image...$(RESET)"
	@DOCKER_BUILDKIT=0 docker build -q -t $(BUILDER_IMAGE) -f Dockerfile.builder . >/dev/null

.PHONY: build-local
## build-local: Build xkey locally (requires webkit, libusb, bluetooth dev packages)
build-local: frontend-build extension-build
	@echo "$(CYAN)$(BOLD)Building xKey (local)...$(RESET)"
	@mkdir -p $(BIN_DIR)
	@CGO_ENABLED=1 $(GOBUILD) -o $(BIN_DIR)/xkey ./cmd/xkey
	@echo "$(GREEN)Binary built: $(BIN_DIR)/xkey$(RESET)"
	@echo "$(GREEN)  Run with GUI:  ./$(BIN_DIR)/xkey$(RESET)"
	@echo "$(GREEN)  Run as CLI:    ./$(BIN_DIR)/xkey --no-gui$(RESET)"

.PHONY: build-full
## build-full: Compile every package and build xkey locally with every WITH_* feature on (embeds frontend/dist as built)
build-full:
	@$(MAKE) --no-print-directory build-profile BUILD_PROFILE=full $(addsuffix =1,$(FEATURE_TOGGLES))

.PHONY: build-minimal
## build-minimal: Compile every package and build xkey locally with every WITH_* feature off (embeds frontend/dist as built)
build-minimal:
	@$(MAKE) --no-print-directory build-profile BUILD_PROFILE=minimal $(addsuffix =0,$(FEATURE_TOGGLES))

# CLI-only build: the nogui tag leaves the desktop GUI out (pkg/gui's Wails
# app, the Wails runtime behind pkg/gui/wailsrt and the embedded frontend), so
# the binary links no Wails or WebKit and needs no frontend/dist. CLI_TAGS
# defaults to BUILD_TAGS without production and webkit2_41; the release passes
# its own (space or comma separated). XKEY_FIPS=1 builds it FIPS-capable (handbook 04-security-model.md
# §1, conventions/configuration.md: GOFIPS140=latest and the fips tag).
CLI_TAGS ?= ble usb codec_json $(PKCS11_TAG) $(OBJSTORE_TAGS)
CLI_LDFLAGS ?=
CLI_BIN ?= $(BIN_DIR)/xkey-cli
XKEY_FIPS ?= 0
FIPS_GOFIPS140 ?= latest
CLI_BUILD_TAGS = nogui $(call go_tags_words,$(CLI_TAGS))$(if $(filter 1,$(XKEY_FIPS)), fips)
CLI_GOENV = CGO_ENABLED=1$(if $(filter 1,$(XKEY_FIPS)), GOFIPS140=$(FIPS_GOFIPS140))

.PHONY: build-cli build-cli-fips print-cli-tags
## build-cli: Build the CLI-only xkey (no GUI: no Wails, WebKit or frontend) to CLI_BIN (XKEY_FIPS=1: FIPS-capable)
build-cli:
	@echo "$(CYAN)$(BOLD)Building CLI-only xKey [tags: $(call go_tags,$(strip $(CLI_BUILD_TAGS)))]$(RESET)"
	@mkdir -p $(dir $(CLI_BIN))
	@$(CLI_GOENV) $(GO) build -buildvcs=false -tags "$(call go_tags,$(strip $(CLI_BUILD_TAGS)))" -ldflags "$(LDFLAGS) $(CLI_LDFLAGS)" -o $(CLI_BIN) ./cmd/xkey
	@echo "$(GREEN)Binary built: $(CLI_BIN)$(RESET)"

## build-cli-fips: Build the FIPS-capable CLI-only xkey (GOFIPS140=latest, fips tag) to build/bin/xkey-cli-fips
build-cli-fips:
	@$(MAKE) --no-print-directory build-cli XKEY_FIPS=1 CLI_BIN=$(if $(filter command line,$(origin CLI_BIN)),$(CLI_BIN),$(BIN_DIR)/xkey-cli-fips)

## print-cli-tags: Print the CLI-only build tags (build-cli builds xkey with them)
print-cli-tags:
	$(info $(call go_tags,$(strip $(CLI_BUILD_TAGS))))

# XKEY_BACKEND_TAGS: every key-backend tag at once, so a tag that only breaks
# in combination fails the build (go-xkms ci.yml job `build`, which built
# ./cmd/xkey under them).
XKEY_BACKEND_TAGS := pkcs8,tpm2,awskms,gcpkms,azurekv,pkcs11,vault,frost

## build-native: Compile every package untagged and under BUILD_TAGS, link xkey (frontend/dist as built: make frontend-build first) and xkey under XKEY_BACKEND_TAGS
# The untagged `go build ./...` is go-xkms ci.yml's Nested Module Build of
# xkey; the XKEY_BACKEND_TAGS link is its `build` job's xkey line.
build-native:
	@echo "$(CYAN)$(BOLD)Building xKey natively [tags: $(call go_tags,$(BUILD_TAGS))]$(RESET)"
	@mkdir -p $(BIN_DIR) $(BUILD_DIR)
	@CGO_ENABLED=1 $(GO) build -buildvcs=false ./...
	@CGO_ENABLED=1 $(GO) build -buildvcs=false -tags "$(call go_tags,$(BUILD_TAGS))" ./...
	@CGO_ENABLED=1 $(GOBUILD) -o $(BIN_DIR)/xkey ./cmd/xkey
	@CGO_ENABLED=1 $(GO) build -buildvcs=false -tags "$(XKEY_BACKEND_TAGS)" -o $(BUILD_DIR)/xkey-backends ./cmd/xkey
	@echo "$(GREEN)Binary built: $(BIN_DIR)/xkey$(RESET)"

# build-profile compiles the module and links xkey under the feature toggles
# its caller sets, embedding frontend/dist as built (make frontend-build;
# only a placeholder is committed); build-local rebuilds the frontend first.
.PHONY: build-profile
build-profile:
	@echo "$(CYAN)$(BOLD)Building the $(BUILD_PROFILE) profile [tags: $(strip $(BUILD_TAGS))]$(RESET)"
	@mkdir -p $(BIN_DIR)
	@CGO_ENABLED=1 $(GO) build -buildvcs=false -tags "$(BUILD_TAGS)" ./...
	@CGO_ENABLED=1 $(GOBUILD) -o $(BIN_DIR)/xkey ./cmd/xkey
	@echo "$(GREEN)$(BUILD_PROFILE) profile built: $(BIN_DIR)/xkey$(RESET)"

.PHONY: dev
## dev: Development mode with Wails hot reload (frontend + backend)
dev: frontend-install
	@echo "$(CYAN)$(BOLD)Starting xKey development server...$(RESET)"
	@GODEBUG=gotypesalias=1 wails dev -tags "$(DEV_TAGS)" -ldflags "$(LDFLAGS)"

.PHONY: dev-browser
## dev-browser: Development mode serving at http://localhost:34115 for Playwright live-backend tests
dev-browser: frontend-install
	@echo "$(CYAN)$(BOLD)Starting xKey dev (browser mode) on :34115...$(RESET)"
	@# GODEBUG=gotypesalias=1 forces go/types to materialize type aliases;
	@# wails v2.12.0 is built with gotypesalias=0 baked in which trips
	@# x/tools/go/packages when a bound package imports parameterized
	@# type aliases (e.g. qrdbsdk.PageResult[E]) from go-qrdb/sdk/go.
	@# -nosyncgomod + -m skip 'go mod tidy'. First-party deps resolve from
	@# Gitea tags (dependency-resolution.md); no workspace is used.
	@GODEBUG=gotypesalias=1 wails dev -browser -nosyncgomod -m -tags "$(DEV_TAGS)" -ldflags "$(LDFLAGS)"

# Hermetic sandbox dirs used by dev-browser-e2e. Override on the command line
# if you want a different location, e.g. make dev-browser-e2e E2E_HOME=/mnt/...
E2E_HOME        ?= /tmp/xkey-e2e-home
E2E_CONFIG      ?= /tmp/xkey-e2e-config
E2E_SOFTHSM_DIR ?= /tmp/xkey-e2e-softhsm

.PHONY: e2e-softhsm-setup
## e2e-softhsm-setup: Idempotently provision a sandboxed SoftHSM2 token (e2e-piv-test) with PIV certs for dev-browser-e2e
## Entirely isolated under $(E2E_SOFTHSM_DIR) via a dedicated SOFTHSM2_CONF — never reads/writes the host ~/.config/softhsm2.
e2e-softhsm-setup:
	@E2E_SOFTHSM_DIR="$(E2E_SOFTHSM_DIR)" bash scripts/e2e-softhsm-setup.sh

.PHONY: dev-browser-e2e
## dev-browser-e2e: Hermetic browser-mode server for Playwright live-backend tests (isolated XKEY_HOME + XDG_CONFIG_HOME + SOFTHSM2_CONF)
## Uses /tmp/xkey-e2e-home, /tmp/xkey-e2e-config, and /tmp/xkey-e2e-softhsm so the real ~/.config/xkey and ~/.config/softhsm2 are never touched.
## Run dev-browser-e2e-clean first to reset the sandbox to a fresh first-run state.
dev-browser-e2e: frontend-install e2e-softhsm-setup
	@echo "$(CYAN)$(BOLD)Starting xKey dev (e2e hermetic mode) on :34115...$(RESET)"
	@echo "$(YELLOW)XKEY_HOME=$(E2E_HOME)  XDG_CONFIG_HOME=$(E2E_CONFIG)  SOFTHSM2_CONF=$(E2E_SOFTHSM_DIR)/softhsm2.conf$(RESET)"
	@mkdir -p "$(E2E_HOME)" "$(E2E_CONFIG)"
	@# See dev-browser comment above for GODEBUG and -nosyncgomod rationale.
	@XKEY_HOME="$(E2E_HOME)" XDG_CONFIG_HOME="$(E2E_CONFIG)" SOFTHSM2_CONF="$(E2E_SOFTHSM_DIR)/softhsm2.conf" \
		GODEBUG=gotypesalias=1 wails dev -browser -nosyncgomod -m -tags "$(DEV_TAGS)" -ldflags "$(LDFLAGS)"

.PHONY: dev-browser-e2e-clean
## dev-browser-e2e-clean: Wipe the e2e sandbox dirs so the next dev-browser-e2e run boots into the first-run wizard
dev-browser-e2e-clean:
	@echo "$(YELLOW)Removing e2e sandbox: $(E2E_HOME) and $(E2E_CONFIG)/xkey$(RESET)"
	@rm -rf "$(E2E_HOME)" "$(E2E_CONFIG)/xkey"
	@echo "$(GREEN)E2E sandbox cleared. Next dev-browser-e2e run starts fresh.$(RESET)"

# ==============================================================================
# Frontend Targets
# ==============================================================================

.PHONY: frontend-install
## frontend-install: Install frontend npm dependencies
# The frontend recipes write their progress to stderr, so a target that
# depends on them keeps stdout for its own output (make licence-inventory).
frontend-install:
	@echo "$(CYAN)Installing frontend dependencies...$(RESET)" >&2
	@cd $(FRONTEND_DIR) && npm ci >&2
	@echo "$(GREEN)Frontend dependencies installed$(RESET)" >&2

.PHONY: frontend-build
## frontend-build: Build frontend for production (installs deps if needed)
# vite empties frontend/dist before it writes; the tracked placeholder
# //go:embed all:dist needs on a clean clone is put back after it.
frontend-build: frontend-install
	@echo "$(CYAN)Building frontend...$(RESET)" >&2
	@cd $(FRONTEND_DIR) && $(VITE) build >&2
	@touch $(FRONTEND_DIR)/dist/.gitkeep
	@echo "$(GREEN)Frontend built$(RESET)" >&2

.PHONY: check-frontend-dist
## check-frontend-dist: Build the frontend (npm ci, vite build) and fail unless frontend/dist holds index.html
# frontend/dist is not committed: CI's frontend job runs this gate, and every
# job that links the real GUI binary runs make frontend-build first.
check-frontend-dist: frontend-build
	@if [ ! -s $(FRONTEND_DIR)/dist/index.html ]; then \
		echo "$(RED)✗ make frontend-build left frontend/dist without index.html$(RESET)"; \
		exit 1; \
	fi
	@echo "$(GREEN)✓ frontend/dist built (index.html present)$(RESET)"

.PHONY: frontend-dev
## frontend-dev: Start frontend development server
frontend-dev: frontend-install
	@echo "$(CYAN)Starting frontend development server...$(RESET)"
	@cd $(FRONTEND_DIR) && $(VITE) dev

.PHONY: frontend-check
## frontend-check: Run svelte-check for type checking
frontend-check: frontend-install
	@echo "$(CYAN)Running svelte-check...$(RESET)"
	@cd $(FRONTEND_DIR) && $(SVELTE_CHECK) --tsconfig ./tsconfig.json
	@echo "$(GREEN)Frontend type checks passed$(RESET)"

.PHONY: frontend-test
## frontend-test: Run frontend unit tests (vitest)
frontend-test: frontend-install
	@echo "$(CYAN)Running frontend unit tests...$(RESET)"
	@cd $(FRONTEND_DIR) && $(VITEST) run
	@echo "$(GREEN)Frontend unit tests passed$(RESET)"

.PHONY: frontend-test-coverage
## frontend-test-coverage: Run frontend unit tests with coverage (vitest)
frontend-test-coverage: frontend-install
	@echo "$(CYAN)Running frontend unit tests with coverage...$(RESET)"
	@cd $(FRONTEND_DIR) && $(VITEST) run --coverage
	@echo "$(GREEN)Frontend unit test coverage report generated$(RESET)"

# ==============================================================================
# Extension Targets
# ==============================================================================

EXTENSION_DIR := $(PROJECT_ROOT)/extension

.PHONY: extension-build extension-build-chrome extension-build-firefox
## extension-build: Build browser extension for Chrome (default)
extension-build: extension-build-chrome

## extension-build-chrome: Build browser extension for Chrome → extension/dist/
extension-build-chrome:
	@echo "$(CYAN)Building browser extension (Chrome)...$(RESET)"
	@cd $(EXTENSION_DIR) && ./build.sh chrome
	@echo "$(GREEN)Chrome extension built: extension/dist/$(RESET)"

## extension-build-firefox: Build browser extension for Firefox → extension/dist-firefox/ + .xpi
extension-build-firefox:
	@echo "$(CYAN)Building browser extension (Firefox)...$(RESET)"
	@cd $(EXTENSION_DIR) && ./build.sh firefox
	@echo "$(GREEN)Firefox extension built: extension/dist-firefox/ + extension/xkey-autofill.xpi$(RESET)"

# ==============================================================================
# Test Targets
# ==============================================================================

.PHONY: test
## test: Run all unit tests with coverage
# Unit tests never reach the host's hardware TPM (go-xkms pkg/tpm2/tpmdev):
# this flag holds every process a test runs to that rule too. Opt in with
# XKMS_TEST_HARDWARE_TPM=1.
# UNIT_TEST_PKGS: the full unit suite, the package set CI runs. It is fixed:
# CI's unit-test shards (print-test-pkgs, scripts/ci-test-shard.sh), the
# nightly FIPS job and the reports on the whole suite (coverage-full) run it,
# never a narrowed GO_TEST_PKGS. Every package with a _test.go file under the
# unit-test tags and -race is in it or in GO_TEST_EXEMPT_PKGS, which says
# why: make assert-tests-in-ci (go-xkey #36) fails on a tested package in
# neither. ./frontend is in it: its test reads frontend/dist, which CI's
# image-tests jobs build first (make frontend-build).
UNIT_TEST_PKGS := ./cmd/... ./pkg/... ./internal/... ./test/... ./tools/... ./scripts/... ./deploy/... ./frontend
# GO_TEST_PKGS: the packages `make test` and `make coverage` run; CI's
# affected-package selection (scripts/ci-affected.py) and unit-test shards
# narrow it, so only targets that support a partial run read it. A local
# default leaves out ./frontend, whose test needs a `make frontend-build`
# first; CI passes its packages explicitly.
GO_TEST_PKGS ?= $(filter-out ./frontend,$(UNIT_TEST_PKGS))
# Tested packages no CI unit-test job runs, each with the reason (none now).
GO_TEST_EXEMPT_PKGS ?=
# unit_tests: go test with the flags $(1) over GO_TEST_PKGS, writing
# COVERAGE_FILE. A word <import path>@<part>/<parts>, which only
# scripts/ci-test-shard.sh writes, is a part of a slow package: then
# scripts/go-test-parts.sh runs the packages and each part (go-xkey #119).
unit_tests = $(if $(findstring @,$(GO_TEST_PKGS)),./scripts/go-test-parts.sh $(COVERAGE_FILE) $(GOTEST) $(1) -- $(GO_TEST_PKGS),$(GOTEST) $(1) -coverprofile=$(COVERAGE_FILE) -covermode=atomic $(GO_TEST_PKGS))
test: export XKMS_DENY_HARDWARE_TPM := 1
test:
	@echo "$(CYAN)$(BOLD)Running unit tests...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(call unit_tests,$(TEST_FLAGS))
	@$(GO) tool cover -func=$(COVERAGE_FILE) | tail -1
	@echo "$(GREEN)Unit tests passed$(RESET)"

.PHONY: test-gui
## test-gui: Run GUI service tests specifically
test-gui:
	@echo "$(CYAN)Running GUI service tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/gui/...
	@echo "$(GREEN)GUI service tests passed$(RESET)"

.PHONY: test-ipc
## test-ipc: Run IPC package unit tests
test-ipc:
	@echo "$(CYAN)Running IPC tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/ipc/...
	@echo "$(GREEN)IPC tests passed$(RESET)"

.PHONY: test-keyboard
## test-keyboard: Run keyboard package unit tests
test-keyboard:
	@echo "$(CYAN)Running keyboard tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/keyboard/...
	@echo "$(GREEN)Keyboard tests passed$(RESET)"

.PHONY: test-notify
## test-notify: Run notification package unit tests
test-notify:
	@echo "$(CYAN)Running notification tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/notify/...
	@echo "$(GREEN)Notification tests passed$(RESET)"

.PHONY: test-staticpw
## test-staticpw: Run static password package unit tests
test-staticpw:
	@echo "$(CYAN)Running static password tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/staticpw/...
	@echo "$(GREEN)Static password tests passed$(RESET)"

.PHONY: test-oath
## test-oath: Run OATH (TOTP/HOTP) package unit tests
test-oath:
	@echo "$(CYAN)Running OATH tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/oath/...
	@echo "$(GREEN)OATH tests passed$(RESET)"

.PHONY: test-phone
## test-phone: Run phone package unit tests
test-phone:
	@echo "$(CYAN)Running phone tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/phone/...
	@echo "$(GREEN)Phone tests passed$(RESET)"

.PHONY: test-oidc
## test-oidc: Run OIDC package unit tests
test-oidc:
	@echo "$(CYAN)Running OIDC tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/oidc/...
	@echo "$(GREEN)OIDC tests passed$(RESET)"

.PHONY: test-gadget
## test-gadget: Run USB gadget package unit tests
test-gadget:
	@echo "$(CYAN)Running USB gadget tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/gadget/...
	@echo "$(GREEN)USB gadget tests passed$(RESET)"

.PHONY: test-ccid
## test-ccid: Run CCID package unit tests
test-ccid:
	@echo "$(CYAN)Running CCID tests...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/ccid/...
	@echo "$(GREEN)CCID tests passed$(RESET)"

.PHONY: playwright-test
## playwright-test: Run Playwright GUI tests (devcontainer with Wails)
playwright-test:
	@echo "$(CYAN)$(BOLD)Running Playwright GUI tests...$(RESET)"
	@cd $(FRONTEND_DIR) && npx playwright test
	@echo "$(GREEN)Playwright tests passed$(RESET)"

.PHONY: playwright-test-vite
## playwright-test-vite: Run Playwright GUI tests against Vite dev server (port 5173)
playwright-test-vite:
	@echo "$(CYAN)$(BOLD)Running Playwright GUI tests (Vite)...$(RESET)"
	@cd $(FRONTEND_DIR) && BASE_URL=http://localhost:5173 npx playwright test
	@echo "$(GREEN)Playwright tests passed$(RESET)"

.PHONY: integration-test
## integration-test: Run ALL integration tests (requires devcontainer)
integration-test: integration-test-cli integration-test-fido2 integration-test-uhid \
	integration-test-phone integration-test-oath integration-test-password \
	integration-test-piv integration-test-ssh integration-test-touch \
	integration-test-oidc integration-test-luks integration-test-extension \
	integration-test-gadget integration-test-ble integration-test-tpm
	@echo "$(GREEN)$(BOLD)All integration tests passed$(RESET)"

.PHONY: integration-test-tpm
## integration-test-tpm: Run TPMService integration tests against the in-process TPM simulator
# The suite lives beside the service it exercises (pkg/gui/services) and is
# guarded by `//go:build integration && tpm_simulator`. INTEGRATION_TEST_FLAGS
# supplies both tags plus CGO, so the simulator links in and NO host TPM
# character device is opened.
integration-test-tpm:
	@echo "$(CYAN)$(BOLD)Running TPM service integration tests (simulator)...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=15m -run 'TestIntegration_TPMService' ./pkg/gui/services/
	@echo "$(GREEN)TPM service integration tests passed$(RESET)"

.PHONY: integration-test-cli
## integration-test-cli: Run CLI, passkey, and backend integration tests
integration-test-cli:
	@echo "$(CYAN)$(BOLD)Running CLI integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/
	@echo "$(GREEN)CLI integration tests passed$(RESET)"

.PHONY: integration-test-fido2
## integration-test-fido2: Run FIDO2/CTAP2 integration tests
integration-test-fido2:
	@echo "$(CYAN)$(BOLD)Running FIDO2 integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/fido2/...
	@echo "$(GREEN)FIDO2 integration tests passed$(RESET)"

.PHONY: integration-test-uhid
## integration-test-uhid: Run UHID virtual device integration tests
integration-test-uhid:
	@echo "$(CYAN)$(BOLD)Running UHID integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/uhid/...
	@echo "$(GREEN)UHID integration tests passed$(RESET)"

.PHONY: integration-test-phone
## integration-test-phone: Run phone/device pairing integration tests
integration-test-phone:
	@echo "$(CYAN)$(BOLD)Running phone integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/phone/...
	@echo "$(GREEN)Phone integration tests passed$(RESET)"

.PHONY: integration-test-phone-tcp
## integration-test-phone-tcp: Run Go TCP E2E tests (MockPhone over real TCP)
integration-test-phone-tcp:
	@echo "$(CYAN)$(BOLD)Running phone TCP E2E integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m -run TestTCPE2E ./test/integration/phone/...
	@echo "$(GREEN)Phone TCP E2E tests passed$(RESET)"

.PHONY: integration-test-phone-android
## integration-test-phone-android: Run Go ↔ real Android app E2E tests (Docker emulator)
integration-test-phone-android:
	@echo "$(CYAN)$(BOLD)Starting Android emulator E2E tests...$(RESET)"
	@. scripts/tool-pins.sh && GO_IMAGE="$$GO_IMAGE" docker compose -f test/integration/phone/docker-compose.yml up --build --abort-on-container-exit --exit-code-from test-runner
	@echo "$(GREEN)Android E2E tests passed$(RESET)"

.PHONY: integration-test-oath
## integration-test-oath: Run OATH (TOTP/HOTP) integration tests
integration-test-oath:
	@echo "$(CYAN)$(BOLD)Running OATH integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/oath/...
	@echo "$(GREEN)OATH integration tests passed$(RESET)"

.PHONY: integration-test-password
## integration-test-password: Run password integration tests
integration-test-password:
	@echo "$(CYAN)$(BOLD)Running password integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/password/...
	@echo "$(GREEN)Password integration tests passed$(RESET)"

.PHONY: integration-test-piv
## integration-test-piv: Run PIV smart card integration tests
integration-test-piv:
	@echo "$(CYAN)$(BOLD)Running PIV integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/piv/...
	@echo "$(GREEN)PIV integration tests passed$(RESET)"

.PHONY: integration-test-piv-yubikey
## integration-test-piv-yubikey: Run PIV YubiKey integration tests (requires stock YubiKey plugged in)
integration-test-piv-yubikey:
	@echo "$(CYAN)$(BOLD)Running PIV YubiKey integration tests...$(RESET)"
	@$(GO) test -v -tags="integration pkcs11 yubikey $(BUILD_TAGS)" -count=1 -timeout=60m ./test/integration/piv/... -run 'TestYubiKey'
	@echo "$(GREEN)PIV YubiKey integration tests passed$(RESET)"

# NOTE: There are no OATH or FIDO2 YubiKey integration targets because xkey has
# no YubiKey backend for either capability yet:
#   - xkey oath routes every command through oath.NewFileStore; there is no
#     CCID OATH applet client and no --backend yubikey flag.
#   - xkey fido2 is a virtual CTAP2 authenticator over UHID; --backend accepts
#     only software/tpm2/phone, with no pass-through to a physical YubiKey.
# The placeholder suites that used to sit here contained only unconditional
# t.Skip calls, so they asserted nothing while implying YubiKey coverage
# existed. Add the backends first, then add real suites and targets.

.PHONY: integration-test-yubikey
## integration-test-yubikey: Run ALL YubiKey hardware integration tests (PIV) — NOT part of global integration-test
integration-test-yubikey: integration-test-piv-yubikey
	@echo "$(GREEN)$(BOLD)All YubiKey hardware integration tests passed$(RESET)"

.PHONY: integration-test-ssh
## integration-test-ssh: Run SSH agent integration tests
integration-test-ssh:
	@echo "$(CYAN)$(BOLD)Running SSH integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/ssh/...
	@echo "$(GREEN)SSH integration tests passed$(RESET)"

.PHONY: integration-test-touch
## integration-test-touch: Run touch/biometric integration tests
integration-test-touch:
	@echo "$(CYAN)$(BOLD)Running touch integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/touch/...
	@echo "$(GREEN)Touch integration tests passed$(RESET)"

.PHONY: integration-test-oidc
## integration-test-oidc: Run OIDC integration tests with Hydra (via docker-compose)
integration-test-oidc:
	@echo "$(CYAN)$(BOLD)Running OIDC integration tests with Hydra...$(RESET)"
	@docker compose -f test/integration/oidc/docker-compose.yml up --build --abort-on-container-exit --exit-code-from test-runner
	@echo "$(GREEN)OIDC integration tests passed$(RESET)"

.PHONY: integration-test-luks
## integration-test-luks: Run LUKS integration tests (requires root + dm-crypt)
integration-test-luks:
	@echo "$(CYAN)$(BOLD)Running LUKS integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=10m ./test/integration/luks/...
	@echo "$(GREEN)LUKS integration tests passed$(RESET)"

.PHONY: integration-test-setup
## integration-test-setup: Run setup wizard integration tests (requires devcontainer)
integration-test-setup:
	@echo "$(CYAN)$(BOLD)Running setup wizard integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=5m ./test/integration/ -run "TestCLI_Pin|TestCLI_Barrier|TestCLI_Password"
	@echo "$(GREEN)Setup wizard integration tests passed$(RESET)"

.PHONY: integration-test-setup-tpm
## integration-test-setup-tpm: Run setup wizard TPM integration tests (requires devcontainer with swtpm)
integration-test-setup-tpm:
	@echo "$(CYAN)$(BOLD)Running setup wizard TPM integration tests...$(RESET)"
	@$(GO) test $(INTEGRATION_TEST_FLAGS) -timeout=5m ./test/integration/ -run "TestCLI_.*TPM"
	@echo "$(GREEN)Setup wizard TPM integration tests passed$(RESET)"

.PHONY: integration-test-extension
## integration-test-extension: Run browser extension E2E integration tests (Docker + Playwright)
integration-test-extension:
	@echo "$(CYAN)$(BOLD)Running browser extension E2E integration tests...$(RESET)"
	@docker compose -f test/integration/extension/docker-compose.yml up --build --abort-on-container-exit --exit-code-from extension-test
	@echo "$(GREEN)Browser extension E2E tests passed$(RESET)"

.PHONY: integration-test-gadget
## integration-test-gadget: Run USB gadget integration tests (requires privileged Docker)
integration-test-gadget:
	@echo "$(CYAN)$(BOLD)Running USB gadget integration tests...$(RESET)"
	@docker compose -f test/integration/gadget/docker-compose.yml up --build --abort-on-container-exit --exit-code-from gadget-tests
	@echo "$(GREEN)USB gadget integration tests passed$(RESET)"

.PHONY: integration-test-ble
## integration-test-ble: Run virtual-hardware BLE integration tests (privileged Docker + host netns)
integration-test-ble: stage-gomodauth
	@echo "$(CYAN)$(BOLD)Running BLE integration tests (virtual HCI controllers)...$(RESET)"
	@GOMODAUTH="$$(cat < '$(subst ','\'',$(MODULE_ENV_FILE))')" || { \
		echo "integration-test-ble: cannot read MODULE_ENV_FILE; the build does not start without it (an empty file selects the public build)" >&2; exit 1; }; \
	export GOMODAUTH; \
	docker compose -f test/integration/ble/docker-compose.yml up --build --abort-on-container-exit --exit-code-from ble-tests
	@echo "$(GREEN)BLE integration tests passed$(RESET)"

.PHONY: integration-test-xkmsd
# $(xkmsd_prebuild) compiles xkmsd and xkmsctl from XKMS_SRC before a suite's
# go test starts: -timeout counts from the start of the test program, so what
# TestMain compiles is taken from the tests' time. The tags and flags are those
# the suites pass to xkmsdtest.Build (go-xkms test/integration/xkmsdtest), so
# TestMain's own build finds every package in the Go build cache and only
# links; a different flag would miss it. Go keys the cache on the directory
# too, and the suite's build sees the one without symlinks, so XKMS_SRC is
# resolved and exported to the suite as that path.
xkmsd_prebuild = if [ -z "$${XKMS_SRC:-}" ]; then \
		echo "$@: XKMS_SRC is not set: set it to a go-xkms checkout at the version go.mod requires; xkmsd and xkmsctl are built from it" >&2; exit 1; fi; \
	XKMS_SRC="$$(CDPATH= cd -P -- "$$XKMS_SRC" && pwd)" || exit 1; export XKMS_SRC; \
	(cd -- "$$XKMS_SRC" && GOWORK=off $(GO) build -buildvcs=false -tags 'codec_cbor codec_json codec_msgpack' -o /dev/null ./cmd/xkmsd ./cmd/xkmsctl) || exit 1

## integration-test-xkmsd: Run the xkey-against-xkmsd api suite go-xkms #2982 handed over against an xkmsd it starts (test/xkmsd/api; needs XKMS_SRC)
# The suites go-xkms ran against its own xkmsd (go-xkms #2982 moved them
# here; docs/tests-from-go-xkms-2982.md). Each keeps its go-xkms build tags.
# The recipe compiles everything first: xkmsd and xkmsctl into the build cache
# (xkmsd_prebuild), and xkey, which it names in XKEY_CLI_BIN unless the caller
# set one. The suite's TestMain then builds xkmsd and xkmsctl from the go-xkms
# checkout XKMS_SRC names, starts xkmsd on every transport through
# xkmsdtest.Start, and sets the KEYSTORE_* environment the harness reads. CI's
# xkmsd-suites job runs this target.
integration-test-xkmsd:
	@echo "$(CYAN)$(BOLD)Running xkey-against-xkmsd integration tests...$(RESET)"
	@$(xkmsd_prebuild); \
	if [ -z "$${XKEY_CLI_BIN:-}" ]; then \
		mkdir -p $(BIN_DIR) && $(GO) build -buildvcs=false -tags='codec_json' -o $(BIN_DIR)/xkey-xkmsd-api ./cmd/xkey || exit 1; \
		XKEY_CLI_BIN=$(CURDIR)/$(BIN_DIR)/xkey-xkmsd-api; export XKEY_CLI_BIN; \
	fi; \
	$(GO) test -v -count=1 -tags='integration' -timeout=10m ./test/xkmsd/api/...
	@echo "$(GREEN)xkey-against-xkmsd integration tests passed$(RESET)"

.PHONY: integration-test-xkmsd-logins
# The suites below need root for uhid, so they run under sudo where it works
# without a prompt. sudo resets the environment, and the sudo on newer Ubuntu
# runners ignores -E ("preserving the entire environment is not supported"),
# so scripts/sudo-with-env.sh passes what they read by name, through a file
# only the caller and root can read: no value is ever an argument.
# XKMSD_SUDO_ENV is what every one of them needs: the Go tool's environment
# (each suite builds xkmsd, and its subprocesses run with the suite's
# environment) and the suites' own inputs. A name unset for the caller stays
# unset; a value with spaces is passed as one word.
XKMSD_SUDO_ENV := PATH HOME TMPDIR XDG_CONFIG_HOME XDG_CACHE_HOME \
	GOROOT GOPATH GOENV GOCACHE GOMODCACHE GOFLAGS GOTOOLCHAIN GOPROXY \
	GOPRIVATE GONOPROXY GONOSUMDB GOSUMDB GOINSECURE GOEXPERIMENT \
	CGO_ENABLED CC CXX PKG_CONFIG_PATH \
	XKMS_SRC XKEY_CLI_BIN
# $(call xkmsd_sudo_go,EXTRA NAMES) is the go command a sudo suite runs: go
# under sudo with XKMSD_SUDO_ENV and EXTRA NAMES that are set, where sudo runs
# without a prompt and the caller is not root; the caller's go otherwise.
xkmsd_sudo_go = ./scripts/sudo-with-env.sh "$(strip $(XKMSD_SUDO_ENV) $(1))" $(GO)

## integration-test-xkmsd-logins: Run the xkey FIDO2 login leg against an xkmsd it starts (test/xkmsd/logins; needs XKMS_SRC and uhid, runs under sudo)
# go-xkms integration-test-logins's xkey leg: the virtual authenticator opens
# a uhid device, so the suite runs under sudo, as it did there. Its TestMain
# builds xkmsd from XKMS_SRC and starts it through xkmsdtest.Start. It needs
# root and /dev/uhid (the harness also creates a hidraw node); its build needs
# only Go and a C compiler. Where sudo cannot run without a prompt the suite
# runs as the caller and fails without uhid. CI's toolchain image has neither
# root nor uhid, so the xkmsd-suites job runs this target on the runner host,
# only on a GitHub-hosted runner, after loading uhid (docs/testing/xkmsd-suites.md).
integration-test-xkmsd-logins:
	@mkdir -p $(BIN_DIR)
	@$(GO) build -buildvcs=false -tags='codec_json' -o $(BIN_DIR)/xkey-logins ./cmd/xkey
	@XKEY_CLI_BIN=$(CURDIR)/$(BIN_DIR)/xkey-logins; export XKEY_CLI_BIN; \
	$(call xkmsd_sudo_go,QUICBAAS_REST_URL QUICBAAS_REST_WEBAUTHN_URL QUICBAAS_TLS_CA QUICBAAS_ADMIN_CERT QUICBAAS_ADMIN_KEY) test -v -count=1 -tags='integration logins' -timeout=10m ./test/xkmsd/logins/...

.PHONY: integration-test-xkmsd-oidc-credentials
## integration-test-xkmsd-oidc-credentials: Run xkey's server-side OIDC credential tests against an xkmsd the suite starts (test/xkmsd/oidccredentials; needs XKMS_SRC)
# go-xkms integration-test-oidc-credentials's xkey half. The suite builds
# xkmsd and xkmsctl from the go-xkms checkout XKMS_SRC names (go-xkms's
# replace directives keep them from building from the module cache) and xkey
# from this module, starts xkmsd on every transport, and needs softhsm2-util.
# The recipe compiles all three into the build cache first, with the suite's
# own tags and flags, as integration-test-xkmsd does.
integration-test-xkmsd-oidc-credentials:
	@$(xkmsd_prebuild); \
	$(GO) build -buildvcs=false -tags 'codec_cbor codec_json codec_msgpack pkcs11' -o /dev/null ./cmd/xkey || exit 1; \
	$(GO) test -v -count=1 -tags='integration codec_cbor codec_json codec_msgpack' -timeout=20m ./test/xkmsd/oidccredentials/...

.PHONY: integration-test-xkmsd-live-pairing
## integration-test-xkmsd-live-pairing: Pair xkey with the software phone, sign in to an xkmsd the suite starts, restart the desktop, the phone and xkmsd, and sign in again (test/xkmsd/livepairing; needs XKMS_SRC, softhsm2-util and uhid, runs under sudo)
# The suite builds xkmsd and xkmsctl from XKMS_SRC and xkey from this
# module (a pkcs11 build for the PIV login, a softphone build for the
# phone), and restarts xkmsd itself. The phone flow offers the phone as a
# security key over uhid, so the suite runs under sudo as
# integration-test-xkmsd-logins does; without uhid it fails with the reason.
# It never skips. Its pass is a software-phone pass only: the last line says
# the real phone was not run.
integration-test-xkmsd-live-pairing:
	@rc=0; $(call xkmsd_sudo_go,) test -v -count=1 -tags='integration' -timeout=30m ./test/xkmsd/livepairing/... || rc=$$?; \
	echo "real phone: NOT RUN"; exit $$rc

.PHONY: integration-test-xkmsd-live-pairing-real
## integration-test-xkmsd-live-pairing-real: The live-pairing flow with the xkey app on a handset over adb and the release xkey (needs XKMS_SRC, uhid, adb and the XKEY_REAL_PHONE_* inputs)
# Inputs, each required: XKEY_REAL_PHONE_SERIAL (adb serial),
# XKEY_REAL_PHONE_NAME (the name the app advertises),
# XKEY_REAL_PHONE_PACKAGE, XKEY_REAL_PHONE_APK and
# XKEY_REAL_PHONE_SIGNING_DIGEST (the app and the hex SHA-256 of its signing
# certificate), XKEY_REAL_PHONE_OTHER_SIGNER_APK (the app signed with another
# certificate), XKEY_REAL_PHONE_ATTESTATION_ROOTS (comma-separated PEM files)
# and XKEY_REAL_PHONE_XKEY (the release binary; a softphone build is refused).
integration-test-xkmsd-live-pairing-real:
	@$(call xkmsd_sudo_go,XKEY_REAL_PHONE_SERIAL XKEY_REAL_PHONE_NAME XKEY_REAL_PHONE_PACKAGE XKEY_REAL_PHONE_APK XKEY_REAL_PHONE_SIGNING_DIGEST XKEY_REAL_PHONE_OTHER_SIGNER_APK XKEY_REAL_PHONE_ATTESTATION_ROOTS XKEY_REAL_PHONE_XKEY ANDROID_SERIAL ANDROID_HOME ANDROID_SDK_ROOT ANDROID_ADB_SERVER_PORT) test -v -count=1 -tags='integration realphone' -run '^TestLivePairing_RealPhone$$' -timeout=30m ./test/xkmsd/livepairing/...

.PHONY: integration-test-xkmsd-truststrap
## integration-test-xkmsd-truststrap: Run the xkey truststrap tests inside an xkmsd bootstrap stack (needs xkms-server)
integration-test-xkmsd-truststrap:
	@sh test/xkmsd/scripts/run-xkey-truststrap-tests.sh

# ==============================================================================
# Coverage Targets
# ==============================================================================
.PHONY: coverage
## coverage: Run the unit suite with -race over GO_TEST_PKGS and fail below COVERAGE_THRESHOLD
# CI runs the two halves apart: coverage-profile in each test shard (its own
# GO_TEST_PKGS, scripts/ci-test-shard.sh), then coverage-check once on the
# shards' profiles joined, so the threshold is still the whole suite's.
coverage:
	@$(MAKE) --no-print-directory coverage-profile
	@$(MAKE) --no-print-directory coverage-check

.PHONY: coverage-profile
## coverage-profile: Run the unit suite with -race over GO_TEST_PKGS and write COVERAGE_FILE (no threshold)
coverage-profile: export XKMS_DENY_HARDWARE_TPM := 1
coverage-profile:
	@echo "$(CYAN)$(BOLD)Generating aggregate coverage report...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(call unit_tests,-race)

.PHONY: coverage-check
## coverage-check: Write the HTML report of COVERAGE_FILE and fail below COVERAGE_THRESHOLD
coverage-check:
	@$(GO) tool cover -html=$(COVERAGE_FILE) -o $(COVERAGE_HTML)
	@total=$$($(GO) tool cover -func=$(COVERAGE_FILE) | awk '/^total:/{sub(/%/,"",$$NF); print $$NF}'); \
	echo "total coverage: $$total% (threshold $(COVERAGE_THRESHOLD)%)"; \
	if [ -z "$$total" ] || awk -v t="$$total" -v m="$(COVERAGE_THRESHOLD)" 'BEGIN{exit !(t < m)}'; then \
		echo "$(RED)✗ coverage $$total% is below COVERAGE_THRESHOLD $(COVERAGE_THRESHOLD)%$(RESET)"; \
		exit 1; \
	fi
	@echo "$(GREEN)Coverage report: $(COVERAGE_HTML)$(RESET)"

# coverage_run_ok: the shell test coverage-full gives each of its test runs.
# $(1) is tee's status (the pipeline's, under /bin/sh without pipefail),
# $(2) the file the test process wrote its own status to, $(3) the run's
# name. A run passes only when tee succeeded, so its log is whole, and the
# recorded status is exactly 0: a missing or empty file, or anything else in
# it, fails. coverage-status-selftest drives it.
coverage_run_ok = \
	if [ "$(1)" != "0" ]; then \
		echo "$(RED)✗ $(3): tee failed (status $(1)); the test log is incomplete$(RESET)"; \
		exit 1; \
	fi; \
	run_status=$$(cat $(2) 2>/dev/null); \
	if [ "$$run_status" != "0" ]; then \
		echo "$(RED)✗ $(3): test status '$$run_status' is not 0$(RESET)"; \
		exit 1; \
	fi

.PHONY: coverage-full
## coverage-full: Generate comprehensive coverage (unit + integration tests)
# The unit half runs UNIT_TEST_PKGS, the package set CI's unit-test shards
# run; ./frontend is in it, so the frontend is built first.
coverage-full: frontend-build
	@echo "$(CYAN)$(BOLD)Running comprehensive coverage (unit + integration)...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@echo "$(CYAN)Step 1: Running unit tests with coverage...$(RESET)"
	@# A pipeline's status is tee's under /bin/sh (no pipefail), and a failing
	@# test still writes a nonempty profile: the test process's own status is
	@# carried out of the pipeline in a file, so a failing assertion fails here.
	@rm -f $(COVERAGE_DIR)/unit.exit; \
		{ $(GOTEST) -race -coverprofile=$(COVERAGE_DIR)/unit.out -covermode=atomic \
		$(UNIT_TEST_PKGS) 2>&1; echo $$? > $(COVERAGE_DIR)/unit.exit; } | tee $(COVERAGE_DIR)/unit.log; \
		tee_status=$$?; \
		$(call coverage_run_ok,$$tee_status,$(COVERAGE_DIR)/unit.exit,unit tests); \
		if [ ! -f "$(COVERAGE_DIR)/unit.out" ] || [ ! -s "$(COVERAGE_DIR)/unit.out" ]; then \
			echo "$(RED)✗ Unit test coverage profile missing or empty$(RESET)"; \
			exit 1; \
		fi
	@echo "$(CYAN)Step 2: Running integration tests with coverage...$(RESET)"
	@rm -f $(COVERAGE_DIR)/integration.exit; \
		{ $(GO) test $(INTEGRATION_TEST_FLAGS) -race \
		-coverprofile=$(COVERAGE_DIR)/integration.out -covermode=atomic \
		./test/integration/... 2>&1; echo $$? > $(COVERAGE_DIR)/integration.exit; } | tee $(COVERAGE_DIR)/integration.log; \
		tee_status=$$?; \
		$(call coverage_run_ok,$$tee_status,$(COVERAGE_DIR)/integration.exit,integration tests); \
		if [ ! -f "$(COVERAGE_DIR)/integration.out" ] || [ ! -s "$(COVERAGE_DIR)/integration.out" ]; then \
			echo "$(RED)✗ Integration test coverage profile missing or empty$(RESET)"; \
			exit 1; \
		fi
	@echo "$(CYAN)Step 3: Merging coverage profiles...$(RESET)"
	@echo "mode: atomic" > $(COVERAGE_FILE)
	@tail -n +2 $(COVERAGE_DIR)/unit.out >> $(COVERAGE_FILE) 2>/dev/null || true
	@tail -n +2 $(COVERAGE_DIR)/integration.out >> $(COVERAGE_FILE) 2>/dev/null || true
	@$(GO) tool cover -html=$(COVERAGE_FILE) -o $(COVERAGE_HTML)
	@$(GO) tool cover -func=$(COVERAGE_FILE) | tail -1
	@echo "$(GREEN)$(BOLD)Comprehensive coverage report: $(COVERAGE_HTML)$(RESET)"

.PHONY: coverage-gui
## coverage-gui: Generate code coverage report for pkg/gui/
coverage-gui:
	@echo "$(CYAN)Generating GUI coverage report...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(GOTEST) -race -coverprofile=$(COVERAGE_DIR)/gui.out -covermode=atomic ./pkg/gui/...
	@$(GO) tool cover -html=$(COVERAGE_DIR)/gui.out -o $(COVERAGE_DIR)/gui.html
	@$(GO) tool cover -func=$(COVERAGE_DIR)/gui.out | tail -1
	@echo "$(GREEN)Coverage report: $(COVERAGE_DIR)/gui.html$(RESET)"

.PHONY: coverage-gadget
## coverage-gadget: Run USB gadget tests with coverage report
coverage-gadget:
	@echo "$(CYAN)Running USB gadget coverage...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(GOTEST) -coverprofile=$(COVERAGE_DIR)/gadget-coverage.out -covermode=atomic ./pkg/gadget/...
	@$(GO) tool cover -func=$(COVERAGE_DIR)/gadget-coverage.out | tail -1
	@echo "$(GREEN)USB gadget coverage complete$(RESET)"

.PHONY: coverage-ccid
## coverage-ccid: Run CCID tests with coverage report
coverage-ccid:
	@echo "$(CYAN)Running CCID coverage...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(GOTEST) -coverprofile=$(COVERAGE_DIR)/ccid-coverage.out -covermode=atomic ./pkg/ccid/...
	@$(GO) tool cover -func=$(COVERAGE_DIR)/ccid-coverage.out | tail -1
	@echo "$(GREEN)CCID coverage complete$(RESET)"

.PHONY: coverage-ipc
## coverage-ipc: Generate IPC package coverage report
coverage-ipc:
	@echo "$(CYAN)Generating IPC coverage report...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(GOTEST) -race -coverprofile=$(COVERAGE_DIR)/ipc.out -covermode=atomic ./pkg/ipc/...
	@$(GO) tool cover -html=$(COVERAGE_DIR)/ipc.out -o $(COVERAGE_DIR)/ipc.html
	@$(GO) tool cover -func=$(COVERAGE_DIR)/ipc.out | tail -1
	@echo "$(GREEN)Coverage report: $(COVERAGE_DIR)/ipc.html$(RESET)"

.PHONY: coverage-keyboard
## coverage-keyboard: Generate keyboard package coverage report
coverage-keyboard:
	@echo "$(CYAN)Generating keyboard coverage report...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(GOTEST) -race -coverprofile=$(COVERAGE_DIR)/keyboard.out -covermode=atomic ./pkg/keyboard/...
	@$(GO) tool cover -html=$(COVERAGE_DIR)/keyboard.out -o $(COVERAGE_DIR)/keyboard.html
	@$(GO) tool cover -func=$(COVERAGE_DIR)/keyboard.out | tail -1
	@echo "$(GREEN)Coverage report: $(COVERAGE_DIR)/keyboard.html$(RESET)"

.PHONY: coverage-notify
## coverage-notify: Generate notification package coverage report
coverage-notify:
	@echo "$(CYAN)Generating notification coverage report...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(GOTEST) -race -coverprofile=$(COVERAGE_DIR)/notify.out -covermode=atomic ./pkg/notify/...
	@$(GO) tool cover -html=$(COVERAGE_DIR)/notify.out -o $(COVERAGE_DIR)/notify.html
	@$(GO) tool cover -func=$(COVERAGE_DIR)/notify.out | tail -1
	@echo "$(GREEN)Coverage report: $(COVERAGE_DIR)/notify.html$(RESET)"

.PHONY: coverage-staticpw
## coverage-staticpw: Generate static password coverage report
coverage-staticpw:
	@echo "$(CYAN)Generating static password coverage report...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(GOTEST) -race -coverprofile=$(COVERAGE_DIR)/staticpw.out -covermode=atomic ./pkg/staticpw/...
	@$(GO) tool cover -html=$(COVERAGE_DIR)/staticpw.out -o $(COVERAGE_DIR)/staticpw.html
	@$(GO) tool cover -func=$(COVERAGE_DIR)/staticpw.out | tail -1
	@echo "$(GREEN)Coverage report: $(COVERAGE_DIR)/staticpw.html$(RESET)"

# Wildcard coverage target for any package under pkg/
.PHONY: coverage-%
coverage-%:
	@echo "$(CYAN)Generating coverage for pkg/$*...$(RESET)"
	@mkdir -p $(COVERAGE_DIR)
	@$(GOTEST) -race -coverprofile=$(COVERAGE_DIR)/$*.out -covermode=atomic ./pkg/$*/...
	@$(GO) tool cover -html=$(COVERAGE_DIR)/$*.out -o $(COVERAGE_DIR)/$*-coverage.html
	@$(GO) tool cover -func=$(COVERAGE_DIR)/$*.out | tail -1
	@echo "$(GREEN)Coverage report: $(COVERAGE_DIR)/$*-coverage.html$(RESET)"

# ==============================================================================
# Lint / Format Targets
# ==============================================================================

.PHONY: fmt
## fmt: Format Go source code with gofmt
fmt:
	@echo "$(CYAN)Formatting code...$(RESET)"
	@$(GOFMT) -s -w .
	@echo "$(GREEN)Code formatted$(RESET)"

.PHONY: fmt-check
## fmt-check: Check if Go code is properly formatted
fmt-check:
	@echo "$(CYAN)Checking code formatting...$(RESET)"
	@UNFORMATTED=$$($(GOFMT) -l . 2>/dev/null | grep -v vendor | grep -v build || true); \
	if [ -n "$$UNFORMATTED" ]; then \
		echo "$(RED)Unformatted files:$(RESET)"; \
		echo "$$UNFORMATTED"; \
		exit 1; \
	fi
	@echo "$(GREEN)Code formatting check passed$(RESET)"

# LINT_TAGS: the widest tag set that compiles together, the transport and
# hardware tags plus every production backend (go-xkms Makefile
# LINT_TAGS_xkey, which go-xkms's `make vet`, `make lint` and
# secure-analyzer passed for xkey). A linter analyses only the files its
# tags select.
LINT_TAGS := ble,pkcs11,usb,codec_json,tpm_simulator,tpm2,awskms,azurekv,gcpkms,vault
# GO_LINT_PKGS: the packages golangci-lint reads; CI's affected-package
# selection narrows it on a scoped pull request.
GO_LINT_PKGS ?= ./...

.PHONY: vet
## vet: Run go vet over the module under LINT_TAGS
vet:
	@echo "$(CYAN)Running go vet [tags: $(call go_tags,$(LINT_TAGS))]...$(RESET)"
	@$(GO) vet -tags "$(call go_tags,$(LINT_TAGS))" ./...
	@echo "$(GREEN)Vet checks passed$(RESET)"

.PHONY: lint
## lint: Run actionlint over the workflows, then golangci-lint under LINT_TAGS over GO_LINT_PKGS
lint: actionlint
	@echo "$(CYAN)$(BOLD)Running linters [tags: $(call go_tags,$(LINT_TAGS))]...$(RESET)"
	@if [ ! -x "$(GOLANGCI_LINT)" ]; then \
		echo "$(RED)✗ golangci-lint is required but not installed$(RESET)"; \
		echo "$(YELLOW)  Install with: make install-tools$(RESET)"; \
		exit 1; \
	fi
	@$(GOLANGCI_LINT) run --build-tags "$(call go_tags,$(LINT_TAGS))" $(GO_LINT_PKGS)
	@echo "$(GREEN)Linter checks passed$(RESET)"

.PHONY: lint-frontend
## lint-frontend: Run svelte-check and eslint on the frontend
lint-frontend: frontend-check
	@echo "$(CYAN)Running frontend linters...$(RESET)"
	@if cd $(FRONTEND_DIR) && npx eslint --version >/dev/null 2>&1; then \
		cd $(FRONTEND_DIR) && npx eslint src/; \
		echo "$(GREEN)Frontend ESLint checks passed$(RESET)"; \
	else \
		echo "$(YELLOW)ESLint not configured, svelte-check only$(RESET)"; \
	fi
	@echo "$(GREEN)Frontend lint complete$(RESET)"

.PHONY: lint-all
## lint-all: Run all linters (Go + frontend)
lint-all: lint lint-frontend
	@echo "$(GREEN)$(BOLD)All lint checks passed$(RESET)"

# ==============================================================================
# Dependency Targets
# ==============================================================================

.PHONY: deps
## deps: Install all dependencies (Go modules + npm packages)
deps: deps-go frontend-install
	@echo "$(GREEN)$(BOLD)All dependencies installed$(RESET)"

.PHONY: deps-go
## deps-go: Download and verify Go module dependencies
deps-go:
	@echo "$(CYAN)Installing Go dependencies...$(RESET)"
	@$(GO) mod download
	@$(GO) mod verify
	@echo "$(GREEN)Go dependencies installed$(RESET)"

.PHONY: deps-gui
## deps-gui: Install Wails CLI and frontend dependencies
deps-gui: frontend-install
	@echo "$(CYAN)Checking Wails CLI...$(RESET)"
	@if ! command -v wails >/dev/null 2>&1; then \
		echo "$(CYAN)Installing Wails CLI...$(RESET)"; \
		$(GO) install github.com/wailsapp/wails/v2/cmd/wails@latest; \
		echo "$(GREEN)Wails CLI installed$(RESET)"; \
	else \
		echo "$(GREEN)Wails CLI already installed: $$(wails version 2>/dev/null || echo 'unknown')$(RESET)"; \
	fi
	@echo "$(GREEN)GUI dependencies ready$(RESET)"

# ==============================================================================
# Clean Targets
# ==============================================================================

.PHONY: clean
## clean: Remove all build artifacts and test outputs
clean:
	@echo "$(CYAN)$(BOLD)Cleaning build artifacts...$(RESET)"
	@$(GOCLEAN)
	@rm -rf $(BUILD_DIR)
	@rm -f *.out *.log *.test *.prof
	@rm -f xkey xkey-gui
	@echo "$(GREEN)Clean complete$(RESET)"

.PHONY: clean-frontend
## clean-frontend: Remove node_modules and frontend build output
clean-frontend:
	@echo "$(CYAN)Cleaning frontend artifacts...$(RESET)"
	@rm -rf $(FRONTEND_DIR)/node_modules
	@rm -rf $(FRONTEND_DIR)/dist
	@echo "$(GREEN)Frontend clean complete$(RESET)"

.PHONY: clean-all
## clean-all: Remove all build artifacts including frontend
clean-all: clean clean-frontend
	@echo "$(GREEN)$(BOLD)Full clean complete$(RESET)"

# ==============================================================================
# Benchmark Targets
# ==============================================================================

.PHONY: bench-gui
## bench-gui: Run GUI service benchmarks
bench-gui:
	@echo "$(CYAN)$(BOLD)Running GUI benchmarks...$(RESET)"
	@mkdir -p $(BUILD_DIR)/bench
	@$(GO) test -tags "$(BUILD_TAGS)" -bench=. -benchmem -run=^$$ ./pkg/gui/... | tee $(BUILD_DIR)/bench/gui.txt
	@echo "$(GREEN)Benchmarks complete: $(BUILD_DIR)/bench/gui.txt$(RESET)"

# Wildcard benchmark target for any package under pkg/
.PHONY: bench-%
bench-%:
	@echo "$(CYAN)$(BOLD)Running benchmarks for pkg/$*...$(RESET)"
	@mkdir -p $(BUILD_DIR)/bench
	@$(GO) test -tags "$(BUILD_TAGS)" -bench=. -benchmem -run=^$$ ./pkg/$*/... | tee $(BUILD_DIR)/bench/$*.txt
	@echo "$(GREEN)Benchmarks complete: $(BUILD_DIR)/bench/$*.txt$(RESET)"

# Wildcard test target for any package under pkg/
.PHONY: test-%
test-%:
	@echo "$(CYAN)Running tests for pkg/$*...$(RESET)"
	@$(GOTEST) $(TEST_FLAGS) ./pkg/$*/...
	@echo "$(GREEN)Tests passed for pkg/$*$(RESET)"

# ==============================================================================
# Docker E2E Targets
# ==============================================================================

.PHONY: playwright-test-docker
## playwright-test-docker: Run Playwright GUI tests in Docker with swtpm and headless browser
playwright-test-docker:
	@echo "$(CYAN)$(BOLD)Building Playwright test container...$(RESET)"
	@cd test/e2e && docker compose build
	@echo "$(CYAN)$(BOLD)Running Playwright GUI tests with swtpm...$(RESET)"
	@cd test/e2e && docker compose run --rm e2e
	@echo "$(GREEN)Playwright tests passed$(RESET)"

.PHONY: playwright-test-piv
## playwright-test-piv: Playwright PIV integration tests
playwright-test-piv:
	@echo "$(CYAN)$(BOLD)Running Playwright PIV tests...$(RESET)"
	@cd $(FRONTEND_DIR) && npx playwright test piv-integration
	@echo "$(GREEN)Playwright PIV tests passed$(RESET)"

# The PKCS#11 test targets need the pkcs11 build tag: without it their test
# files are not compiled, and `go test` passes without running a test. Each
# target has its guard as first prerequisite. Only WITH_PKCS11=1, the default,
# passes it: `false` or an empty value reads as an opt-out, and is refused even
# though the tag selection above drops the tag for 0 alone.
ifeq ($(WITH_PKCS11),1)
  PKCS11_TEST_GUARD := :
else
  PKCS11_TEST_GUARD = echo "$(RED)$* needs WITH_PKCS11=1$(RESET)" >&2; exit 1
endif
PKCS11_TEST_GUARDS := $(addprefix require-pkcs11-for-,integration-test-fido2-adapter \
	integration-test-piv-pkcs11 integration-test-pkcs11)
.PHONY: $(PKCS11_TEST_GUARDS)
$(PKCS11_TEST_GUARDS): require-pkcs11-for-%:
	@$(PKCS11_TEST_GUARD)

# $(call go_test_some,<-run pattern>,<package>) runs the integration tests that
# match the pattern, and fails when there is none: `go test` alone passes then.
# A test that skips counts as run. Only the output of -v has lines that start
# with `=== RUN`: -v comes after the flags, which a caller may override, and
# -json=false overrides a -json in GOFLAGS. The subshell keeps its trap from
# replacing the caller's, and the file carries the status of `go test` past the
# pipe.
define go_test_some
( out=$$(mktemp -d) && trap 'rm -rf "$$out"' EXIT && \
	{ $(GO) test $(INTEGRATION_TEST_FLAGS) -v -json=false -count=1 -timeout=10m -run '$(1)' $(2); echo $$? > "$$out/status"; } | tee "$$out/log" && \
	read -r status < "$$out/status" && \
	{ [ "$$status" -eq 0 ] || exit "$$status"; } && \
	{ grep -q '^=== RUN' "$$out/log" || { echo "$(RED)$@: no test in $(2) matches $(1)$(RESET)" >&2; exit 1; }; } )
endef

.PHONY: integration-test-fido2-adapter
## integration-test-fido2-adapter: FIDO2 adapter integration tests with ALL backends (software + TPM2 + PKCS#11)
integration-test-fido2-adapter: require-pkcs11-for-integration-test-fido2-adapter
	@echo "$(CYAN)$(BOLD)Running FIDO2 adapter integration tests (software + TPM2 + PKCS#11)...$(RESET)"
	@# A SoftHSM token of its own, in a temporary store: the tests never touch the
	@# user's tokens. PKCS11_MODULE names the library when it is not at the
	@# default path of test/integration/fido2/backend_test.go.
	@store=$$(mktemp -d) && trap 'rm -rf "$$store"' EXIT && \
		mkdir "$$store/tokens" && \
		echo "directories.tokendir = $$store/tokens" > "$$store/softhsm2.conf" && \
		export SOFTHSM2_CONF="$$store/softhsm2.conf" && \
		softhsm2-util --init-token --free --label xkey-fido2-adapter --so-pin 12345678 --pin 123456 && \
		export PKCS11_TOKEN_LABEL=xkey-fido2-adapter PKCS11_PIN=123456 PKCS11_SO_PIN=12345678 && \
		$(call go_test_some,^TestWebAuthnFlow_AllBackends_,./test/integration/fido2/)
	@echo "$(GREEN)FIDO2 adapter integration tests passed (all backends)$(RESET)"

.PHONY: integration-test-piv-pkcs11
## integration-test-piv-pkcs11: PIV PKCS#11 certificate storage and key tests (requires SoftHSM)
integration-test-piv-pkcs11: require-pkcs11-for-integration-test-piv-pkcs11
	@echo "$(CYAN)$(BOLD)Running PKCS#11 PIV integration tests with SoftHSM...$(RESET)"
	@$(call go_test_some,^TestPKCS11CertStorage_,./test/integration/piv/)
	@$(call go_test_some,^TestPKCS11PIV_KeyOutlivesTheProcess$$,./cmd/xkey/cmd/)
	@echo "$(GREEN)PKCS#11 PIV integration tests passed$(RESET)"

.PHONY: integration-test-pkcs11
## integration-test-pkcs11: Run all PKCS#11 integration tests (FIDO2 adapter + PIV certs)
integration-test-pkcs11: require-pkcs11-for-integration-test-pkcs11 integration-test-fido2-adapter integration-test-piv-pkcs11
	@echo "$(GREEN)$(BOLD)All PKCS#11 integration tests passed$(RESET)"

.PHONY: integration-test-fido2-hardware
## integration-test-fido2-hardware: Run FIDO2 backend adapter tests against real swtpm + SoftHSM2 in Docker
integration-test-fido2-hardware:
	@echo "$(CYAN)$(BOLD)Building FIDO2 hardware-backend test container...$(RESET)"
	@cd test/integration && docker compose -f docker-compose.fido2-hardware.yml build
	@echo "$(CYAN)$(BOLD)Running FIDO2 adapter tests against real swtpm + SoftHSM2...$(RESET)"
	@cd test/integration && docker compose -f docker-compose.fido2-hardware.yml run --rm fido2-hardware-test
	@echo "$(GREEN)$(BOLD)FIDO2 hardware-backend tests passed$(RESET)"

.PHONY: playwright-test-shell
## playwright-test-shell: Open a shell in the Playwright test container for debugging
playwright-test-shell:
	@cd test/e2e && docker compose run --rm --entrypoint bash e2e

# ==============================================================================
# Skill Generation Targets
# ==============================================================================

SKILL_REFERENCE := skills/xkey-agent/reference/cli.md
SKILLGEN_TAGS   := ble codec_json

.PHONY: skill-reference
## skill-reference: Regenerate the agent skill's complete CLI reference from the cobra command tree
skill-reference:
	@mkdir -p $(dir $(SKILL_REFERENCE))
	@GOWORK=off $(GO) run -tags '$(SKILLGEN_TAGS)' ./tools/skillgen > $(SKILL_REFERENCE)
	@echo "$(GREEN)✓ $(SKILL_REFERENCE) regenerated$(RESET)"

.PHONY: check-skill-reference
## check-skill-reference: Fail when the CLI reference is stale or SKILL.md cites a nonexistent command/flag
check-skill-reference:
	@tmp=$$(mktemp); \
	GOWORK=off $(GO) run -tags '$(SKILLGEN_TAGS)' ./tools/skillgen > "$$tmp" || { rm -f "$$tmp"; exit 1; }; \
	if ! diff -u $(SKILL_REFERENCE) "$$tmp" >/dev/null; then \
		rm -f "$$tmp"; \
		echo "$(RED)✗ $(SKILL_REFERENCE) is stale: run 'make skill-reference'$(RESET)"; \
		exit 1; \
	fi; \
	rm -f "$$tmp"; \
	GOWORK=off $(GO) run -tags '$(SKILLGEN_TAGS)' ./tools/skillgen -check skills/xkey-agent/SKILL.md || { echo "$(RED)✗ SKILL.md cites a command or flag xkey does not have$(RESET)"; exit 1; }; \
	echo "$(GREEN)✓ skill reference is current and SKILL.md matches the command tree$(RESET)"

# ==============================================================================
# CI Targets (handbook ci-standard.md; ci-template v1.86.0)
# ==============================================================================
# ci.yml, nightly.yml and scans.yml run these in the toolchain image
# (scripts/in-toolchain-image.sh), so a stage that fails in CI fails the same
# way on a workstation.

# The xKey GUI's Wails bindings are generated from its Go services. The wails
# CLI runs at the version go.mod pins, as pkg@version so its own dependencies
# stay out of this module, with the build tags wails.json names.
WAILS_VERSION = $(shell awk '/github.com\/wailsapp\/wails\/v2 /{print $$2}' go.mod)
WAILS_TAGS = $(shell sed -n 's/.*"tags": *"\([^"]*\)".*/\1/p' wails.json)

.PHONY: generate-wailsjs
## generate-wailsjs: Regenerate the xKey GUI's Wails bindings (frontend/wailsjs)
generate-wailsjs:
	@echo "$(CYAN)$(BOLD)→ Generating the xKey GUI's Wails bindings ($(WAILS_VERSION))...$(RESET)"
	@out=$$(GOWORK=off $(GO) run github.com/wailsapp/wails/v2/cmd/wails@$(WAILS_VERSION) generate module -tags "$(WAILS_TAGS)" 2>&1) || { echo "$$out"; exit 1; }

.PHONY: check-wailsjs
## check-wailsjs: Fail when the committed Wails bindings differ from the Go services
check-wailsjs: generate-wailsjs
	@if [ -n "$$(git -c core.fileMode=false status --porcelain --untracked-files=all -- frontend/wailsjs)" ]; then \
		echo "$(RED)$(BOLD)✗ The xKey GUI's Wails bindings are out of date with its Go services:$(RESET)"; \
		git -c core.fileMode=false status --short -- frontend/wailsjs; \
		echo "$(YELLOW)  Commit the regenerated frontend/wailsjs (make generate-wailsjs).$(RESET)"; \
		exit 1; \
	fi
	@echo "$(GREEN)✓ Wails bindings match the Go services$(RESET)"

.PHONY: test-web
## test-web: Type-check and unit-test the xKey GUI frontend (npm ci, svelte-check with warnings as errors, vitest coverage)
# go-xkms `make test-web`'s xKey GUI leg, the command its CI ran.
test-web:
	@echo "$(CYAN)$(BOLD)→ Type-checking and testing the xKey GUI frontend...$(RESET)"
	@cd $(FRONTEND_DIR) && npm ci --silent && npm run check -- --fail-on-warnings && npm run test:coverage
	@echo "$(GREEN)✓ xKey GUI frontend tests passed$(RESET)"

# actionlint validates workflow syntax, expressions, runner labels and every
# run: script (with shellcheck on PATH). Pinned at ACTIONLINT_VERSION
# (scripts/tool-pins.sh); a missing or different version is replaced by the
# pin. Findings print path, line and message only (ci-standard.md §5).
ACTIONLINT_MODULE := github.com/rhysd/actionlint/cmd/actionlint
ACTIONLINT_CONFIG := $(CURDIR)/.github/actionlint.yaml
ACTIONLINT_FORMAT := {{range $$err := .}}{{$$err.Filepath}}:{{$$err.Line}}:{{$$err.Column}}: {{$$err.Message}} [{{$$err.Kind}}]{{println}}{{end}}

.PHONY: actionlint
## actionlint: Lint .github/workflows with actionlint at ACTIONLINT_VERSION
actionlint:
	@echo "$(CYAN)$(BOLD)→ Running actionlint $(ACTIONLINT_VERSION)...$(RESET)"
	@[ -f "$(ACTIONLINT_CONFIG)" ] || { echo "$(RED)✗ $(ACTIONLINT_CONFIG) is missing$(RESET)"; exit 1; }
	@set --; for f in .github/workflows/*.yml .github/workflows/*.yaml; do [ -f "$$f" ] && set -- "$$@" "$$f"; done; \
	[ $$# -gt 0 ] || { echo "$(RED)✗ no workflows in .github/workflows$(RESET)"; exit 1; }; \
	bin=$$(command -v actionlint 2>/dev/null || echo "$$($(GO) env GOPATH)/bin/actionlint"); \
	if [ "$$($$bin -version 2>/dev/null | head -n 1)" != "$(ACTIONLINT_VERSION)" ]; then \
		$(MAKE) --no-print-directory install-actionlint || exit 1; \
		bin="$$($(GO) env GOPATH)/bin/actionlint"; \
	fi; \
	$$bin -config-file "$(ACTIONLINT_CONFIG)" -format '$(ACTIONLINT_FORMAT)' "$$@" || { echo "$(RED)✗ actionlint found problems$(RESET)"; exit 1; }
	@echo "$(GREEN)✓ Workflows pass actionlint$(RESET)"

# The secure-analyzer sweep (go-xkms#549): go-qrdb's pkg/secure analyzer run as
# `go vet -vettool` over the module under LINT_TAGS, as go-xkms swept xkey.
# scripts/secure-analyzer-allowlist.txt is the exemption list, not a baseline.
export SECURE_ANALYZER_RUNGS := . $(LINT_TAGS)
export SECURE_ANALYZER_ALLOWLIST := $(CURDIR)/scripts/secure-analyzer-allowlist.txt

.PHONY: secure-analyzer
## secure-analyzer: Run go-qrdb's pkg/secure analyzer over the module under LINT_TAGS
secure-analyzer:
	@./scripts/secure-analyzer.sh --sweep

.PHONY: assert-tests-in-ci
## assert-tests-in-ci: Fail when a package with _test.go files is in neither UNIT_TEST_PKGS (CI's unit-test shards) nor GO_TEST_EXEMPT_PKGS
# go-xkey #36: tests that no pull request ran. CI runs it in unit-test shard 1
# (scripts/ci-test-shard.sh).
assert-tests-in-ci:
	@GO_BUILD_TAGS='$(call go_tags,$(TEST_TAGS))' GO_TEST_PKGS='$(UNIT_TEST_PKGS)' GO_TEST_EXEMPT_PKGS='$(GO_TEST_EXEMPT_PKGS)' sh scripts/assert-tests-in-ci.sh

.PHONY: assert-tests-in-ci-selftest
## assert-tests-in-ci-selftest: Prove assert-tests-in-ci fails on a module-wide go list failure and on a race-only tested package outside the patterns
assert-tests-in-ci-selftest:
	@./scripts/assert-tests-in-ci.test.sh

.PHONY: ci-test-shard-selftest ci-join-coverage-selftest
## ci-test-shard-selftest: Prove scripts/ci-test-shard.sh puts every package in exactly one unit-test shard (throwaway module, no network)
ci-test-shard-selftest:
	@./scripts/ci-test-shard.test.sh

## ci-join-coverage-selftest: Prove scripts/ci-join-coverage.sh joins every shard's newest profile or fails, and coverage-check fails below COVERAGE_THRESHOLD and without a total (fixtures, no network)
ci-join-coverage-selftest:
	@./scripts/ci-join-coverage.test.sh

.PHONY: fido2-uhid-check-selftest
## fido2-uhid-check-selftest: Prove scripts/ci/run-fido2-uhid.sh refuses a log with a skipped, missing or failed FIDO2 daemon test, and a libfido2 that is not the pinned one (fixtures, no uhid device, no network)
fido2-uhid-check-selftest:
	@./scripts/ci/run-fido2-uhid.test.sh

.PHONY: build-tags-selftest
## build-tags-selftest: Prove the WITH_* toggles select the same tags on the command line and as assignments, and the opt-outs drop theirs
# go-xkms test/scripts/xkey-build-tags.test.sh, ported (go-xkms #2982).
build-tags-selftest:
	@./scripts/xkey-build-tags.test.sh

.PHONY: coverage-status-selftest
## coverage-status-selftest: Prove coverage-full's run check fails on a failed tee and on any recorded test status but exactly 0
coverage-status-selftest:
	@d=$$(mktemp -d); trap 'rm -rf "$${d:?}"' EXIT; \
	echo 0 > $$d/pass.exit; echo 1 > $$d/fail.exit; : > $$d/empty.exit; echo "0 0" > $$d/garbage.exit; \
	echo log | tee $$d >/dev/null 2>&1; tee_failed=$$?; \
	if [ "$$tee_failed" = "0" ]; then echo "$(RED)✗ selftest: tee into a directory did not fail$(RESET)"; exit 1; fi; \
	for c in "$$tee_failed pass" "0 fail" "0 empty" "0 garbage" "0 missing"; do \
		set -- $$c; \
		if ( $(call coverage_run_ok,$$1,$$d/$$2.exit,selftest) ) >/dev/null 2>&1; then \
			echo "$(RED)✗ selftest: accepted tee status $$1 with test status '$$2'$(RESET)"; exit 1; \
		fi; \
	done; \
	( $(call coverage_run_ok,0,$$d/pass.exit,selftest) ) >/dev/null || { echo "$(RED)✗ selftest: refused a passing run$(RESET)"; exit 1; }; \
	echo "$(GREEN)coverage-status-selftest: ok$(RESET)"

.PHONY: pkcs11-test-guards-selftest
## pkcs11-test-guards-selftest: Prove the PKCS#11 test targets stop without WITH_PKCS11=1 and fail when no test ran (stub go and SoftHSM, no network)
pkcs11-test-guards-selftest:
	@./scripts/pkcs11-test-guards.test.sh

.PHONY: sudo-with-env-selftest
## sudo-with-env-selftest: Prove the sudo suites get their environment with no value in an argument list, and leave no file of it behind (fake sudo and go)
sudo-with-env-selftest:
	@./scripts/sudo-with-env.test.sh

.PHONY: release-build-selftest
## release-build-selftest: Prove scripts/release-build.sh builds the desktop variants with the desktop tags and refuses a released binary without the app or with a library outside its list (stand-ins, no network)
release-build-selftest:
	@./scripts/release-build.test.sh

.PHONY: release-sbom-selftest
## release-sbom-selftest: Prove the SBOM of a released binary is refused with a module or static library missing, a wrong SHA-256 or a component without a licence (stand-ins, no network)
release-sbom-selftest:
	@./scripts/release-sbom.test.sh

.PHONY: release-publish-selftest
## release-publish-selftest: Prove a release run publishes the variants that passed, names the others, and completes a release without replacing a complete variant (stand-ins, no network)
release-publish-selftest:
	@./scripts/release-publish.test.sh

# The licence inventory of the release (#54; SPEC row sbom): every module
# the four release variants link on amd64 and arm64 (go list -deps under
# XKEY_INVENTORY_TAGS, release.yml's XKEY_RELEASE_TAGS: every key backend
# and ble; the script adds the desktop tags to the two desktop variants) and
# every frontend package, with its licence from the pinned Trivy, against docs/licence-allowlist. A
# report, not a gate: off-list and unknown lines do not fail it.
.PHONY: licence-inventory licence-inventory-selftest
XKEY_INVENTORY_TAGS := $(XKEY_BACKEND_TAGS),ble
## licence-inventory: Build the frontend, then list the resolved Go module graph and the frontend packages with their licences and where each ships, marked allowed, off-list or unknown against docs/licence-allowlist (needs the pinned trivy: make install-trivy)
# The frontend build's notices name what the production bundle holds; the
# self-test below needs no build. frontend-build stays a prerequisite, so
# beside another target that needs it (make -j licence-inventory
# check-frontend-dist) Make builds once; its recipes write to stderr, so
# stdout holds only the rows (make licence-inventory > inventory.tsv).
licence-inventory: frontend-build
	@XKEY_RELEASE_TAGS="$(XKEY_INVENTORY_TAGS)" GO="$(GO)" ./scripts/licence-inventory.sh

## licence-inventory-selftest: Prove the licence inventory marks allowed, off-list, unknown and two-licence dependencies right and fails on a failed tool or an empty module list (fixtures, no network)
licence-inventory-selftest:
	@./scripts/licence-inventory.test.sh

.PHONY: secure-analyzer-selftest
## secure-analyzer-selftest: Prove the secure-analyzer gate goes red on a planted violation and green on its clean counterpart
secure-analyzer-selftest:
	@./scripts/secure-analyzer-selftest.sh

# The repository's own gates beside `make lint`, run by ci.yml's lint-gates
# job in the toolchain image with no network: none starts a container, calls
# sudo or installs a tool.
.PHONY: lint-gates
## lint-gates: Run the gates beside lint (fmt-check, vet, check-skill-reference, secure-analyzer-selftest, secure-analyzer, build-tags-selftest, pkcs11-test-guards-selftest, assert-tests-in-ci-selftest, ci-test-shard-selftest, ci-join-coverage-selftest, fido2-uhid-check-selftest, licence-inventory-selftest, sudo-with-env-selftest, release-build-selftest, coverage-status-selftest, release-sbom-selftest, release-publish-selftest)
lint-gates: fmt-check vet check-skill-reference secure-analyzer-selftest secure-analyzer build-tags-selftest pkcs11-test-guards-selftest assert-tests-in-ci-selftest ci-test-shard-selftest ci-join-coverage-selftest fido2-uhid-check-selftest licence-inventory-selftest sudo-with-env-selftest release-build-selftest coverage-status-selftest release-sbom-selftest release-publish-selftest
	@echo "$(GREEN)$(BOLD)✓ Lint gates passed$(RESET)"

.PHONY: extension-build-selftest
## extension-build-selftest: Prove extension/build.sh packs the code in src/ as it is now into the Firefox package and leaves the Chrome build alone; test-web runs it first (stand-ins, needs node, no network)
# Not one of the lint-gates: their toolchain image has no node, and the job that
# runs test-web does.
extension-build-selftest:
	@./scripts/extension-build.test.sh

test-web: extension-build-selftest

# gosec exclusions are go-xkms's (each documented there); go-xkms's gosec run
# excluded xkey/, so this is the first gosec gate over this tree.
GOSEC_EXCLUDE := G103,G104,G115,G117,G204,G302,G304,G306,G401,G402,G407,G501,G505,G703,G704,G705

.PHONY: gosec
## gosec: Run gosec (fails on MEDIUM or higher)
gosec:
	@echo "$(CYAN)$(BOLD)→ Running gosec...$(RESET)"
	@command -v gosec >/dev/null 2>&1 || { echo "$(RED)✗ gosec is required (make install-gosec)$(RESET)"; exit 1; }
	@gosec$(call go_tags_flag,$(LINT_TAGS)) -exclude=$(GOSEC_EXCLUDE) -severity medium -confidence medium \
		-exclude-dir=test -exclude-dir=testdata -exclude-generated ./...

.PHONY: vuln
## vuln: Run govulncheck under LINT_TAGS
# VULN_GOMEMLIMIT: govulncheck's soft heap limit. A finding makes it build the
# whole program's call graph (about 9 GB peak; 7.5 GB under 7GiB), which an
# 8g stage cannot hold (PR #1).
VULN_GOMEMLIMIT ?= 7GiB
vuln:
	@echo "$(CYAN)$(BOLD)→ Running govulncheck...$(RESET)"
	@command -v govulncheck >/dev/null 2>&1 || { echo "$(RED)✗ govulncheck is required (make install-govulncheck)$(RESET)"; exit 1; }
	@GOMEMLIMIT=$(VULN_GOMEMLIMIT) govulncheck$(call go_tags_flag,$(LINT_TAGS)) ./...

.PHONY: modverify
## modverify: Verify module integrity against go.sum
modverify:
	@$(GO) mod verify

.PHONY: trivy
## trivy: Trivy filesystem scan (vuln, secret; CRITICAL and HIGH fail)
trivy:
	@command -v trivy >/dev/null 2>&1 || { echo "$(RED)✗ trivy is required (make install-trivy)$(RESET)"; exit 1; }
	@trivy fs --scanners vuln,secret --severity CRITICAL,HIGH --exit-code 1 --ignorefile .trivyignore \
		--skip-dirs test --skip-dirs build --skip-dirs frontend/node_modules --skip-dirs extension/node_modules .

.PHONY: security
## security: The devops.md §8 suite (gosec, govulncheck, go mod verify, trivy fs)
security: gosec vuln modverify trivy
	@echo "$(GREEN)$(BOLD)✓ All security scans passed$(RESET)"

# DEPS_CHECK_LAG is the scans.yml contract (fail on the full gate); the check
# fails on any direct requirement behind a release 7 days old or older.
DEPS_CHECK_LAG ?= fail

.PHONY: deps-check
## deps-check: Fail when a direct dependency is behind its newest release (7-day grace, `// held:` reasons)
deps-check:
	@./scripts/deps-check.sh

.PHONY: deps-bump
## deps-bump: Move every direct requirement deps-check reports to its newest release, then tidy
deps-bump:
	@$(GO) list -m -u -f '{{if and (not .Main) (not .Indirect) (not .Replace) .Update}}{{.Path}}@{{.Update.Version}}{{end}}' all | \
		while read -r m; do [ -z "$$m" ] || grep -q "^[[:space:]]*$${m%@*} .*// held:" go.mod || echo "$$m"; done | \
		xargs -r $(GO) get
	@$(GO) mod tidy

.PHONY: install-actionlint
## install-actionlint: Install actionlint at ACTIONLINT_VERSION into GOPATH/bin
install-actionlint:
	@$(GO) install $(ACTIONLINT_MODULE)@$(ACTIONLINT_VERSION)

.PHONY: install-gosec
## install-gosec: Install gosec at GOSEC_VERSION
install-gosec:
	@$(GO) install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)

.PHONY: install-govulncheck
## install-govulncheck: Install govulncheck at GOVULNCHECK_VERSION
install-govulncheck:
	@$(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

.PHONY: install-trivy
## install-trivy: Install the pinned, checksum-verified trivy (.trivy-version)
install-trivy:
	@./scripts/install-trivy.sh "$$($(GO) env GOPATH)/bin"

.PHONY: install-tools
## install-tools: Install golangci-lint, gosec, govulncheck, trivy and actionlint at their pins
install-tools: install-gosec install-govulncheck install-trivy install-actionlint
	@$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)

# Module-fetch credentials as a BuildKit secret file (dependency-resolution.md
# §6): sourceable `export` lines from the environment's GOPRIVATE and
# GIT_CONFIG_*, written 0600 into build/docker/devcontainer/ (gitignored and
# dockerignored). Every value is single-quoted for a POSIX shell, so a reader
# that sources the file gets its exact contents, and all GIT_CONFIG_COUNT
# entries are written. Empty when none is set: modules resolve publicly.
GOMODAUTH_FILE := build/docker/devcontainer/gomodauth.env

.PHONY: stage-gomodauth
stage-gomodauth:
	@umask 077; : > "$(GOMODAUTH_FILE)" || exit 1; \
	n="$${GIT_CONFIG_COUNT:-0}"; \
	case "$$n" in *[!0-9]*) echo "stage-gomodauth: GIT_CONFIG_COUNT is not a number" >&2; exit 1;; esac; \
	[ "$$n" -gt 0 ] || exit 0; \
	put() { \
		r="$$2"; printf "export %s='" "$$1"; \
		while :; do \
			case "$$r" in *"'"*) printf "%s'\\\\''" "$${r%%"'"*}"; r="$${r#*"'"}";; *) break;; esac; \
		done; \
		printf "%s'\n" "$$r"; \
	}; \
	( \
		put GOPRIVATE "$${GOPRIVATE:-}"; put GIT_CONFIG_COUNT "$$n"; i=0; \
		while [ "$$i" -lt "$$n" ]; do \
			for v in "GIT_CONFIG_KEY_$$i" "GIT_CONFIG_VALUE_$$i"; do \
				eval "set -- \"\$${$$v-}\" \"\$${$$v+set}\""; \
				[ -n "$$2" ] || { echo "stage-gomodauth: $$v is not set, and GIT_CONFIG_COUNT counts it" >&2; exit 1; }; \
				put "$$v" "$$1"; \
			done; \
			i=$$((i + 1)); \
		done \
	) > "$(GOMODAUTH_FILE)" || { : > "$(GOMODAUTH_FILE)"; exit 1; }

# The devcontainer image (build/docker/devcontainer/Dockerfile) every CI stage
# runs in (ci-standard.md §2). TOOLCHAIN_TAG hashes everything the toolchain
# stage is built from, so an unchanged tree reuses its image (§9).
DEVCONTAINER_DIR := build/docker/devcontainer
TOOLCHAIN_INPUTS := $(DEVCONTAINER_DIR)/Dockerfile $(DEVCONTAINER_DIR)/openssl-pkcs11.cnf \
	$(TOOL_PINS) scripts/build-softhsm.sh go.mod go.sum
TOOLCHAIN_TAG = $(shell cat $(TOOLCHAIN_INPUTS) | sha256sum | cut -c1-16)
TOOLCHAIN_IMAGE = go-xkey-toolchain:$(TOOLCHAIN_TAG)
IT_IMAGE ?= go-xkey-it:local
# IT_CI_IMAGE: the integration image named by its content, the committed tree
# plus any uncommitted or untracked change, and APK_INDEX_SUM (`none` here: no
# base image has apk).
APK_INDEX_SUM ?=
IT_CI_IMAGE = go-xkey-ci-it:$(shell { git rev-parse 'HEAD^{tree}'; git diff HEAD; \
	git ls-files -oz --exclude-standard | xargs -0r sha256sum; \
	$(if $(APK_INDEX_SUM),printf 'APK_INDEX_SUM=%s\n' '$(APK_INDEX_SUM)';) } 2>/dev/null | sha256sum | cut -c1-16)
MODULE_ENV_FILE ?= $(GOMODAUTH_FILE)
# GO_BUILD_PROXY reaches the build only as the BuildKit secret goproxy, never
# as a build argument (devcontainer.md §4).
GO_BUILD_PROXY ?=
export GO_BUILD_PROXY
GOPROXY_SECRET = goproxy_secret=$$(mktemp) || exit 1; \
	trap 'rm -f -- "$$goproxy_secret"' EXIT; \
	printf '%s' "$${GO_BUILD_PROXY:-}" > "$$goproxy_secret";
DEVCONTAINER_BUILD = DOCKER_BUILDKIT=1 docker buildx build --load \
	--build-arg GO_IMAGE=$(GO_IMAGE) \
	--secret id=goproxy,src="$$goproxy_secret" \
	--secret id=apt_proxy,env=DEVCACHE_APT_PROXY \
	--secret id=gomodauth,src=$(MODULE_ENV_FILE) \
	-f $(DEVCONTAINER_DIR)/Dockerfile
REQUIRE_BUILDX = @docker buildx version >/dev/null 2>&1 || { echo "docker buildx is required to build $(DEVCONTAINER_DIR)/Dockerfile" >&2; exit 1; }

.PHONY: toolchain-image
## toolchain-image: Print the toolchain image tag (go-xkey-toolchain:<hash>)
toolchain-image:
	@echo $(TOOLCHAIN_IMAGE)

.PHONY: it-image
## it-image: Print the content-addressed integration image tag (go-xkey-ci-it:<hash>)
it-image:
	@echo $(IT_CI_IMAGE)

.PHONY: docker-build
## docker-build: Build the toolchain and integration images
docker-build: docker-build-toolchain docker-build-it

.PHONY: docker-build-toolchain
## docker-build-toolchain: Build the toolchain image every CI stage runs in
# The tag is content-addressed, so a present image is current; a lost load
# race between jobs on one daemon is success once the image is there.
docker-build-toolchain: stage-gomodauth
	$(REQUIRE_BUILDX)
	$(GOPROXY_SECRET) \
	if docker image inspect $(TOOLCHAIN_IMAGE) >/dev/null 2>&1; then \
		echo "$(TOOLCHAIN_IMAGE) is present"; \
	else \
		$(DEVCONTAINER_BUILD) --target toolchain -t $(TOOLCHAIN_IMAGE) . || \
			docker image inspect $(TOOLCHAIN_IMAGE) >/dev/null 2>&1; \
	fi

.PHONY: docker-build-it
## docker-build-it: Build the integration image (the `integration` stage)
docker-build-it: stage-gomodauth
	$(REQUIRE_BUILDX)
	$(GOPROXY_SECRET) \
	if [ "$(IT_IMAGE)" = "$(IT_CI_IMAGE)" ] && docker image inspect $(IT_IMAGE) >/dev/null 2>&1; then \
		echo "$(IT_IMAGE) is present"; \
	else \
		$(DEVCONTAINER_BUILD) --target integration --build-arg APK_INDEX_SUM='$(APK_INDEX_SUM)' -t $(IT_IMAGE) . || \
			{ [ "$(IT_IMAGE)" = "$(IT_CI_IMAGE)" ] && docker image inspect $(IT_IMAGE) >/dev/null 2>&1; }; \
	fi

# ==============================================================================
# Help Target
# ==============================================================================

.PHONY: help
## help: Display this help message
help:
	@echo "$(BOLD)$(BLUE)xKey Desktop GUI Makefile$(RESET)"
	@echo "$(CYAN)Wails v2 desktop application with Svelte 4 + TypeScript + TailwindCSS$(RESET)"
	@echo ""
	@echo "$(BOLD)Version: $(VERSION)$(RESET)"
	@echo ""
	@echo "$(BOLD)Usage:$(RESET)"
	@echo "  make $(YELLOW)<target>$(RESET)"
	@echo ""
	@echo "$(BOLD)Build Targets:$(RESET)"
	@grep -E '^## (build|dev-gui)' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ": "}; {printf "  $(YELLOW)%-28s$(RESET) %s\n", $$1, $$2}' | \
		sed 's/^## //'
	@echo ""
	@echo "$(BOLD)Frontend Targets:$(RESET)"
	@grep -E '^## frontend' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ": "}; {printf "  $(YELLOW)%-28s$(RESET) %s\n", $$1, $$2}' | \
		sed 's/^## //'
	@echo ""
	@echo "$(BOLD)Test Targets:$(RESET)"
	@grep -E '^## (test|integration)' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ": "}; {printf "  $(YELLOW)%-28s$(RESET) %s\n", $$1, $$2}' | \
		sed 's/^## //'
	@echo ""
	@echo "$(BOLD)Coverage Targets:$(RESET)"
	@grep -E '^## coverage' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ": "}; {printf "  $(YELLOW)%-28s$(RESET) %s\n", $$1, $$2}' | \
		sed 's/^## //'
	@echo ""
	@echo "$(BOLD)Lint / Format Targets:$(RESET)"
	@grep -E '^## (lint|fmt|vet)' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ": "}; {printf "  $(YELLOW)%-28s$(RESET) %s\n", $$1, $$2}' | \
		sed 's/^## //'
	@echo ""
	@echo "$(BOLD)Dependency Targets:$(RESET)"
	@grep -E '^## deps' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ": "}; {printf "  $(YELLOW)%-28s$(RESET) %s\n", $$1, $$2}' | \
		sed 's/^## //'
	@echo ""
	@echo "$(BOLD)Clean Targets:$(RESET)"
	@grep -E '^## clean' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ": "}; {printf "  $(YELLOW)%-28s$(RESET) %s\n", $$1, $$2}' | \
		sed 's/^## //'
	@echo ""
	@echo "$(BOLD)Benchmark Targets:$(RESET)"
	@grep -E '^## bench' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ": "}; {printf "  $(YELLOW)%-28s$(RESET) %s\n", $$1, $$2}' | \
		sed 's/^## //'
	@echo ""
	@echo "$(BOLD)Docker E2E Targets:$(RESET)"
	@grep -E '^## test-e2e-docker' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ": "}; {printf "  $(YELLOW)%-28s$(RESET) %s\n", $$1, $$2}' | \
		sed 's/^## //'
	@echo ""
	@echo "$(BOLD)Wildcard Targets:$(RESET)"
	@echo "  $(YELLOW)test-<package>$(RESET)              Run tests for pkg/<package>/..."
	@echo "  $(YELLOW)coverage-<package>$(RESET)          Generate coverage for pkg/<package>/..."
	@echo "  $(YELLOW)bench-<package>$(RESET)             Run benchmarks for pkg/<package>/..."
	@echo ""
	@echo "$(BOLD)Examples:$(RESET)"
	@echo "  make build                    Build CLI and GUI binaries"
	@echo "  make dev-gui                  Start Wails dev mode with hot reload"
	@echo "  make test                     Run all unit tests"
	@echo "  make coverage-gui             Generate GUI coverage report"
	@echo "  make lint-all                 Run Go and frontend linters"
	@echo "  make deps                     Install Go and npm dependencies"
	@echo "  make clean-all                Remove all artifacts including node_modules"
