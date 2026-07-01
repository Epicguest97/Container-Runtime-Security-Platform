#!/usr/bin/env bash
# bootstrap.sh — Sets up the Container Runtime Security Platform for development.
# Run this once on a fresh Linux host (Ubuntu 22.04+ recommended).

set -euo pipefail

echo "=== Container Runtime Security Platform — Bootstrap ==="

# ─────────────────────────────────────────────────────────────
# Go
# ─────────────────────────────────────────────────────────────
if ! command -v go &>/dev/null; then
  echo "[INFO] Go not found. Please install Go 1.21+ from https://go.dev/dl/"
  exit 1
fi
echo "[OK] Go $(go version | awk '{print $3}')"

# ─────────────────────────────────────────────────────────────
# Download Go dependencies
# ─────────────────────────────────────────────────────────────
echo "[INFO] Downloading Go modules..."
go mod tidy

# ─────────────────────────────────────────────────────────────
# Build binaries
# ─────────────────────────────────────────────────────────────
echo "[INFO] Building binaries..."
mkdir -p bin
go build -o bin/server ./backend/cmd/server
go build -o bin/agent  ./backend/cmd/agent
echo "[OK] Binaries built: bin/server  bin/agent"

# ─────────────────────────────────────────────────────────────
# Run unit tests
# ─────────────────────────────────────────────────────────────
echo "[INFO] Running unit tests..."
go test ./backend/pkg/ruleengine/... -count=1
echo "[OK] All tests passed"

echo ""
echo "=== Bootstrap complete! ==="
echo ""
echo "To start the full stack with Docker Compose (requires Docker + running Docker daemon):"
echo "  cd docker && docker compose up -d"
echo ""
echo "To run server locally (requires PostgreSQL + Redis running):"
echo "  ./bin/server -config configs/server.yaml"
echo ""
echo "To run the agent locally (requires Linux + Docker socket):"
echo "  sudo ./bin/agent -config configs/agent.yaml"
