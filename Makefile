BINARY_DIR     := bin
SERVER_BINARY  := $(BINARY_DIR)/server
AGENT_BINARY   := $(BINARY_DIR)/agent
CONFIG_DIR     := configs
GO             := go

# Build-time version metadata injected into the binary.
VERSION        ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
GIT_COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME     ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS        := -ldflags="-s -w \
  -X 'main.Version=$(VERSION)' \
  -X 'main.GitCommit=$(GIT_COMMIT)' \
  -X 'main.BuildTime=$(BUILD_TIME)'"

GOFLAGS        := $(LDFLAGS)

.PHONY: all build build-server build-agent test lint clean install-deps run-server run-agent

## ─── Build ───────────────────────────────────────────────────────────────────

all: build

build: build-server build-agent

build-server:
	@mkdir -p $(BINARY_DIR)
	$(GO) build $(GOFLAGS) -o $(SERVER_BINARY) ./backend/cmd/server
	@echo "[OK] Built $(SERVER_BINARY)"

build-agent:
	@mkdir -p $(BINARY_DIR)
	$(GO) build $(GOFLAGS) -o $(AGENT_BINARY) ./backend/cmd/agent
	@echo "[OK] Built $(AGENT_BINARY)"

## ─── Test ────────────────────────────────────────────────────────────────────

test:
	$(GO) test ./backend/... -v -count=1

test-rules:
	$(GO) test ./backend/pkg/ruleengine/... -v -count=1

## ─── Lint ────────────────────────────────────────────────────────────────────

lint:
	@command -v golangci-lint &>/dev/null || (echo "golangci-lint not found — run: go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest"; exit 1)
	golangci-lint run ./backend/...

## ─── Run (dev mode — no systemd) ────────────────────────────────────────────

run-server: build-server
	./$(SERVER_BINARY) -config $(CONFIG_DIR)/server.yaml -dev=true

run-agent: build-agent
	./$(AGENT_BINARY) -config $(CONFIG_DIR)/agent.yaml -dev=true

## ─── Install to system ───────────────────────────────────────────────────────
## Copies binaries to /usr/local/bin and installs systemd services.
## Requires root (sudo make install).

INSTALL_DIR    := /usr/local/bin
SYSTEMD_DIR    := /etc/systemd/system
CONFIG_DEST    := /etc/crsp

install: build
	@echo "[INFO] Installing CRSP binaries..."
	install -m 755 $(SERVER_BINARY) $(INSTALL_DIR)/crsp-server
	install -m 755 $(AGENT_BINARY)  $(INSTALL_DIR)/crsp-agent
	mkdir -p $(CONFIG_DEST)
	cp -n $(CONFIG_DIR)/server.yaml $(CONFIG_DEST)/server.yaml 2>/dev/null || true
	cp -n $(CONFIG_DIR)/agent.yaml  $(CONFIG_DEST)/agent.yaml  2>/dev/null || true
	cp -n $(CONFIG_DIR)/server.yaml.example $(CONFIG_DEST)/server.yaml.example 2>/dev/null || true
	install -m 644 scripts/systemd/crsp-server.service $(SYSTEMD_DIR)/crsp-server.service
	install -m 644 scripts/systemd/crsp-agent.service  $(SYSTEMD_DIR)/crsp-agent.service
	systemctl daemon-reload
	@echo "[OK] Installed. Run: sudo systemctl enable --now crsp-server crsp-agent"

uninstall:
	systemctl stop crsp-server crsp-agent 2>/dev/null || true
	systemctl disable crsp-server crsp-agent 2>/dev/null || true
	rm -f $(INSTALL_DIR)/crsp-server $(INSTALL_DIR)/crsp-agent
	rm -f $(SYSTEMD_DIR)/crsp-server.service $(SYSTEMD_DIR)/crsp-agent.service
	systemctl daemon-reload
	@echo "[OK] Uninstalled"

## ─── Database ────────────────────────────────────────────────────────────────

db-migrate:
	psql "$$DATABASE_URL" -f database/migrations/000001_init_schema.up.sql
	@echo "[OK] Migration applied"

db-rollback:
	psql "$$DATABASE_URL" -f database/migrations/000001_init_schema.down.sql
	@echo "[OK] Migration rolled back"

## ─── Cleanup ─────────────────────────────────────────────────────────────────

clean:
	rm -rf $(BINARY_DIR)
	@echo "[OK] Cleaned build artifacts"

## ─── Deps ────────────────────────────────────────────────────────────────────

install-deps:
	$(GO) mod download
	$(GO) mod tidy
	@echo "[OK] Go dependencies downloaded"

## ─── Help ────────────────────────────────────────────────────────────────────

help:
	@echo ""
	@echo "Container Runtime Security Platform — Makefile targets"
	@echo "────────────────────────────────────────────────────────"
	@echo "  make build          Build agent + server binaries"
	@echo "  make test           Run all unit tests"
	@echo "  make run-server     Dev run: server (dev logging)"
	@echo "  make run-agent      Dev run: agent  (dev logging)"
	@echo "  make install        Install binaries + systemd services (root)"
	@echo "  make uninstall      Remove everything installed (root)"
	@echo "  make db-migrate     Apply SQL migrations (set DATABASE_URL)"
	@echo "  make db-rollback    Rollback SQL migrations"
	@echo "  make clean          Remove build artifacts"
	@echo ""
