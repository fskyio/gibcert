.DEFAULT_GOAL := build

APP := gibcert
CMD := ./cmd/$(APP)
RECEIVE_APP := gibcert-receive
RECEIVE_CMD := ./cmd/$(RECEIVE_APP)
PREFIX ?= /usr/local
DESTDIR ?=
BASH_COMPLETION_DIR ?= $(PREFIX)/share/bash-completion/completions
ZSH_COMPLETION_DIR  ?= $(PREFIX)/share/zsh/site-functions
FISH_COMPLETION_DIR ?= $(PREFIX)/share/fish/vendor_completions.d
MAN1_DIR ?= $(PREFIX)/share/man/man1
MAN5_DIR ?= $(PREFIX)/share/man/man5

GO ?= go
GOFLAGS ?=
NFPM_VERSION ?= v2.49.0
MODULE := $(shell $(GO) list -m)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
BUILT_BY ?= make
LDFLAGS ?= -s -w -X $(MODULE)/internal/buildinfo.Version=$(VERSION) -X $(MODULE)/internal/buildinfo.Commit=$(COMMIT) -X $(MODULE)/internal/buildinfo.Date=$(DATE) -X $(MODULE)/internal/buildinfo.BuiltBy=$(BUILT_BY)
BUILD_FLAGS ?= -trimpath -ldflags "$(LDFLAGS)"

CONFIG ?=
STATE_DIR ?= .state
ARGS ?= help
CONTAINER ?= podman
PEBBLE_MODE ?= container
PEBBLE_IMAGE ?= ghcr.io/letsencrypt/pebble:latest
PEBBLE_MODULE ?= github.com/letsencrypt/pebble/v2
PEBBLE_CMD ?= $(PEBBLE_MODULE)/cmd/pebble@latest
PEBBLE_EAB_NAME ?= gibcert-pebble-eab
PEBBLE_EAB_URL ?= https://127.0.0.1:14000/dir
PEBBLE_EAB_CONFIG ?= $(CURDIR)/internal/acmeclient/testdata/pebble-eab-config.json
PEBBLE_EAB_PID ?= $(STATE_DIR)/pebble-eab.pid
PEBBLE_EAB_LOG ?= $(STATE_DIR)/pebble-eab.log
INTEGRATION_IMAGE ?= gibcert-integration
INTEGRATION_RUN ?=
INTEGRATION_FLAGS ?= -v -count=1
SITE_OUT ?= $(CURDIR)/build/site
SITE_BASE_URL ?= https://gibcert.fsky.io
SITE_RELEASES_API ?= https://gitfield.org/api/v1/repos/fsky/gibcert/releases?limit=20
SITE_ADDR ?= 127.0.0.1:8080

.PHONY: help all build run install uninstall completions test test-race test-integration test-integration-nix integration-image test-integration-container test-pebble-eab pebble-eab-up pebble-down lint vet fmt fmt-check tidy clean check config-check version snapshot release site site-serve site-test

help:
	@printf '%s\n' \
		'Targets:' \
		'  make build          Build ./gibcert and ./gibcert-receive' \
		'  make version        Print CLI version metadata' \
		'  make run            Run the CLI (override ARGS=...)' \
		'  make install        Install binaries, shell completions, and manpages' \
		'  make uninstall      Remove installed binaries, shell completions, and manpages' \
		'  make completions    Regenerate contrib/completions/ from the binary' \
		'  make test           Run unit tests' \
		'  make test-race      Run tests with the race detector' \
		'  make test-integration           Run real-software integration tests (requires tools on PATH)' \
		'  make test-integration-nix       Run integration tests inside nix develop .#integration' \
		'  make integration-image          Build the OCI integration test image (CONTAINER=podman|docker)' \
		'  make test-integration-container Build and run integration tests in a container' \
		'  make test-pebble-eab Start Pebble with EAB required and run EAB integration tests' \
		'  make lint           Run formatting check and go vet' \
		'  make fmt            Format Go files' \
		'  make tidy           Tidy go.mod/go.sum' \
		'  make snapshot       Build local release archives and Linux packages in dist/' \
		'  make release        Build and publish a Gitea release (requires TAG and GITEA_TOKEN)' \
		'  make site           Build the static website into build/site/' \
		'  make site-serve     Build and serve the website locally (SITE_ADDR=...)' \
		'  make site-test      Vet and test the website generator' \
		'  make clean          Remove build output' \
		'  make config-check   Validate CONFIG with an isolated state dir' \
		'' \
		'Examples:' \
		'  make run ARGS="--config testdata/example.scfg check"' \
		'  make config-check CONFIG=testdata/example.scfg' \
		'  make test-integration-nix INTEGRATION_RUN=TestRFC2136' \
		'  make test-integration-container CONTAINER=docker' \
		'  make test-pebble-eab CONTAINER=docker' \
		'  make test-pebble-eab PEBBLE_MODE=go-run' \
		'  make install PREFIX=/usr/local'

all: lint test build

build:
	$(GO) build $(GOFLAGS) $(BUILD_FLAGS) -o $(APP) $(CMD)
	$(GO) build $(GOFLAGS) $(BUILD_FLAGS) -o $(RECEIVE_APP) $(RECEIVE_CMD)

version: build
	./$(APP) version
	./$(RECEIVE_APP) --version

run:
	$(GO) run $(GOFLAGS) $(CMD) $(ARGS)

install: build completions
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(APP) $(DESTDIR)$(PREFIX)/bin/$(APP)
	install -m 0755 $(RECEIVE_APP) $(DESTDIR)$(PREFIX)/bin/$(RECEIVE_APP)
	install -d $(DESTDIR)$(BASH_COMPLETION_DIR)
	install -m 0644 contrib/completions/$(APP).bash $(DESTDIR)$(BASH_COMPLETION_DIR)/$(APP)
	install -d $(DESTDIR)$(ZSH_COMPLETION_DIR)
	install -m 0644 contrib/completions/_$(APP) $(DESTDIR)$(ZSH_COMPLETION_DIR)/_$(APP)
	install -d $(DESTDIR)$(FISH_COMPLETION_DIR)
	install -m 0644 contrib/completions/$(APP).fish $(DESTDIR)$(FISH_COMPLETION_DIR)/$(APP).fish
	install -d $(DESTDIR)$(MAN1_DIR) $(DESTDIR)$(MAN5_DIR)
	install -m 0644 docs/man/$(APP).1 $(DESTDIR)$(MAN1_DIR)/$(APP).1
	install -m 0644 docs/man/$(RECEIVE_APP).1 $(DESTDIR)$(MAN1_DIR)/$(RECEIVE_APP).1
	install -m 0644 docs/man/$(APP).scfg.5 $(DESTDIR)$(MAN5_DIR)/$(APP).scfg.5

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(APP)
	rm -f $(DESTDIR)$(PREFIX)/bin/$(RECEIVE_APP)
	rm -f $(DESTDIR)$(BASH_COMPLETION_DIR)/$(APP)
	rm -f $(DESTDIR)$(ZSH_COMPLETION_DIR)/_$(APP)
	rm -f $(DESTDIR)$(FISH_COMPLETION_DIR)/$(APP).fish
	rm -f $(DESTDIR)$(MAN1_DIR)/$(APP).1
	rm -f $(DESTDIR)$(MAN1_DIR)/$(RECEIVE_APP).1
	rm -f $(DESTDIR)$(MAN5_DIR)/$(APP).scfg.5

completions: build
	./$(APP) completion bash > contrib/completions/$(APP).bash
	./$(APP) completion zsh  > contrib/completions/_$(APP)
	./$(APP) completion fish > contrib/completions/$(APP).fish

test:
	$(GO) test $(GOFLAGS) ./...

test-race:
	$(GO) test $(GOFLAGS) -race ./...

test-integration:
	$(GO) test $(GOFLAGS) -tags=integration $(INTEGRATION_FLAGS) ./test/integration $(if $(INTEGRATION_RUN),-run '$(INTEGRATION_RUN)')

test-integration-nix:
	nix develop .#integration -c $(MAKE) test-integration INTEGRATION_RUN="$(INTEGRATION_RUN)" INTEGRATION_FLAGS="$(INTEGRATION_FLAGS)"

integration-image:
	$(CONTAINER) build -t $(INTEGRATION_IMAGE) -f test/integration/Containerfile test/integration

test-integration-container: integration-image
	$(CONTAINER) run --rm \
		-v "$(CURDIR):/src:ro" \
		-w /src \
		-e GOCACHE=/tmp/go-build \
		-e GOMODCACHE=/tmp/go-mod \
		$(INTEGRATION_IMAGE) \
		go test $(GOFLAGS) -tags=integration $(INTEGRATION_FLAGS) ./test/integration $(if $(INTEGRATION_RUN),-run '$(INTEGRATION_RUN)')

pebble-eab-up:
	@mkdir -p "$(STATE_DIR)"
	@if [ "$(PEBBLE_MODE)" = "container" ]; then \
		$(CONTAINER) rm -f $(PEBBLE_EAB_NAME) >/dev/null 2>&1 || true; \
		$(CONTAINER) run -d --name $(PEBBLE_EAB_NAME) \
			-p 127.0.0.1:14000:14000 \
			-p 127.0.0.1:15000:15000 \
			-e PEBBLE_VA_NOSLEEP=1 \
			--mount type=bind,src=$(PEBBLE_EAB_CONFIG),target=/test/pebble-eab-config.json,ro \
			$(PEBBLE_IMAGE) -config /test/pebble-eab-config.json; \
	elif [ "$(PEBBLE_MODE)" = "go-run" ]; then \
		if [ -f "$(PEBBLE_EAB_PID)" ] && kill -0 "$$(cat "$(PEBBLE_EAB_PID)")" >/dev/null 2>&1; then \
			kill "$$(cat "$(PEBBLE_EAB_PID)")" >/dev/null 2>&1 || true; \
		fi; \
		rm -f "$(PEBBLE_EAB_PID)" "$(PEBBLE_EAB_LOG)"; \
		pebble_dir="$$($(GO) list -m -f '{{.Dir}}' $(PEBBLE_MODULE)@latest)"; \
		(cd "$$pebble_dir" && exec env PEBBLE_VA_NOSLEEP=1 $(GO) run $(PEBBLE_CMD) -config "$(PEBBLE_EAB_CONFIG)") >"$(PEBBLE_EAB_LOG)" 2>&1 & \
		echo $$! >"$(PEBBLE_EAB_PID)"; \
	else \
		echo 'unsupported PEBBLE_MODE="$(PEBBLE_MODE)" (want container or go-run)'; \
		exit 2; \
	fi
	@for i in $$(seq 1 50); do \
		if curl -kfsS $(PEBBLE_EAB_URL) >/dev/null 2>&1; then \
			echo 'Pebble EAB is ready at $(PEBBLE_EAB_URL) ($(PEBBLE_MODE))'; \
			exit 0; \
		fi; \
		sleep 0.2; \
	done; \
	if [ "$(PEBBLE_MODE)" = "container" ]; then \
		$(CONTAINER) logs $(PEBBLE_EAB_NAME); \
	else \
		cat "$(PEBBLE_EAB_LOG)"; \
	fi; \
	exit 1

pebble-down:
	@$(CONTAINER) rm -f $(PEBBLE_EAB_NAME) >/dev/null 2>&1 || true
	@if [ -f "$(PEBBLE_EAB_PID)" ]; then \
		kill "$$(cat "$(PEBBLE_EAB_PID)")" >/dev/null 2>&1 || true; \
		rm -f "$(PEBBLE_EAB_PID)"; \
	fi
	@rm -f "$(PEBBLE_EAB_LOG)"

test-pebble-eab:
	@set -e; \
	$(MAKE) pebble-eab-up; \
	trap '$(MAKE) pebble-down' EXIT; \
	GIBCERT_PEBBLE_EAB_DIRECTORY_URL=$(PEBBLE_EAB_URL) \
		$(GO) test $(GOFLAGS) ./internal/acmeclient -run 'TestPebbleEAB' -count=1 -v

lint: fmt-check vet

vet:
	$(GO) vet $(GOFLAGS) ./...
	$(GO) vet $(GOFLAGS) -tags=integration ./test/integration

fmt:
	$(GO) fmt $(GOFLAGS) ./...

fmt-check:
	@test -z "$$($(GO)fmt -l .)" || { \
		echo 'Go files need formatting:'; \
		$(GO)fmt -l .; \
		exit 1; \
	}

tidy:
	$(GO) mod tidy

snapshot:
	GO="$(GO)" NFPM_VERSION="$(NFPM_VERSION)" BUILT_BY=snapshot ./scripts/release-build.sh

release:
	@test -n "$(TAG)" || { \
		echo 'Set TAG=vX.Y.Z (and GITEA_TOKEN=...) to publish a release'; \
		exit 2; \
	}
	GO="$(GO)" NFPM_VERSION="$(NFPM_VERSION)" VERSION="$(TAG)" BUILT_BY=release ./scripts/release-build.sh
	TAG="$(TAG)" ./scripts/release-publish.sh

clean:
	rm -rf $(APP) $(RECEIVE_APP) dist build coverage.out

check: all

config-check:
	@test -n "$(CONFIG)" || { \
		echo 'Set CONFIG=path/to/gibcert.scfg'; \
		exit 2; \
	}
	$(GO) run $(GOFLAGS) $(CMD) --config $(CONFIG) --state-dir $(STATE_DIR) check

site:
	cd site && $(GO) run $(GOFLAGS) . -repo $(CURDIR) -out $(SITE_OUT) -base-url $(SITE_BASE_URL) -releases-api "$(SITE_RELEASES_API)"

site-serve:
	cd site && $(GO) run $(GOFLAGS) . -repo $(CURDIR) -out $(SITE_OUT) -base-url $(SITE_BASE_URL) -releases-api "$(SITE_RELEASES_API)" -serve $(SITE_ADDR)

site-test:
	cd site && $(GO) vet $(GOFLAGS) ./... && $(GO) test $(GOFLAGS) ./...
