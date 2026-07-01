#!/usr/bin/env bash
# install.sh — Installs the Container Runtime Security Platform directly on a
# Linux server (no Docker required).
#
# Tested on: Ubuntu 22.04 LTS / Ubuntu 24.04 LTS
# Requires:  sudo / root privileges
#
# Usage:
#   sudo bash scripts/install.sh
#
# What this script does:
#   1. Installs system packages (PostgreSQL, Redis, build tools)
#   2. Creates the 'crsp' system user for the server process
#   3. Sets up the PostgreSQL database and user
#   4. Builds Go binaries from source
#   5. Copies config files to /etc/crsp/
#   6. Installs and enables systemd services
#   7. Applies database migrations
#   8. Prints a status summary

set -euo pipefail

# ─── Colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# ─── Config ───────────────────────────────────────────────────────────────────
INSTALL_DIR=/usr/local/bin
CONFIG_DEST=/etc/crsp
LOG_DIR=/var/log/crsp
SYSTEMD_DIR=/etc/systemd/system

DB_NAME=crsp
DB_USER=crsp
DB_PASS=$(openssl rand -hex 16)   # Random password — saved to /etc/crsp/server.yaml

# ─── Root check ───────────────────────────────────────────────────────────────
[[ "$EUID" -ne 0 ]] && error "This script must be run as root (sudo bash scripts/install.sh)"

# ─── 1. System packages ───────────────────────────────────────────────────────
info "Updating apt and installing dependencies..."
apt-get update -qq
apt-get install -y --no-install-recommends \
    postgresql postgresql-client \
    redis-server \
    curl wget git ca-certificates \
    build-essential \
    2>/dev/null

# ─── 2. Go ────────────────────────────────────────────────────────────────────
if ! command -v go &>/dev/null; then
    warn "Go not found. Installing Go 1.23..."
    GO_VERSION=1.23.4
    ARCH=$(dpkg --print-architecture | sed 's/amd64/amd64/;s/arm64/arm64/')
    curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${ARCH}.tar.gz" \
        | tar -C /usr/local -xz
    ln -sf /usr/local/go/bin/go /usr/local/bin/go
fi
info "Go $(go version | awk '{print $3}')"

# ─── 3. crsp system user ──────────────────────────────────────────────────────
if ! id crsp &>/dev/null; then
    info "Creating 'crsp' system user..."
    useradd --system --no-create-home --shell /usr/sbin/nologin crsp
fi

# ─── 4. PostgreSQL setup ──────────────────────────────────────────────────────
info "Configuring PostgreSQL..."
systemctl enable --now postgresql

sudo -u postgres psql -tc "SELECT 1 FROM pg_roles WHERE rolname='${DB_USER}'" \
    | grep -q 1 || sudo -u postgres psql -c "CREATE ROLE ${DB_USER} LOGIN PASSWORD '${DB_PASS}';"

sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname='${DB_NAME}'" \
    | grep -q 1 || sudo -u postgres psql -c "CREATE DATABASE ${DB_NAME} OWNER ${DB_USER};"

info "PostgreSQL: database '${DB_NAME}' ready"

# ─── 5. Redis ─────────────────────────────────────────────────────────────────
info "Enabling Redis..."
# Bind to localhost only and disable protected-mode complaint
sed -i 's/^bind 127.0.0.1 -::1/bind 127.0.0.1/' /etc/redis/redis.conf 2>/dev/null || true
systemctl enable --now redis-server
info "Redis listening on 127.0.0.1:6379"

# ─── 6. Build binaries ────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

info "Building CRSP binaries from source..."
cd "$PROJECT_ROOT"
go mod download
go build -ldflags="-s -w" -o bin/server ./backend/cmd/server
go build -ldflags="-s -w" -o bin/agent  ./backend/cmd/agent
info "Binaries built successfully"

# ─── 7. Install binaries ──────────────────────────────────────────────────────
info "Installing binaries to ${INSTALL_DIR}..."
install -m 755 bin/server "${INSTALL_DIR}/crsp-server"
install -m 755 bin/agent  "${INSTALL_DIR}/crsp-agent"

# ─── 8. Config files ──────────────────────────────────────────────────────────
info "Installing config files to ${CONFIG_DEST}..."
mkdir -p "${CONFIG_DEST}"

# Generate server.yaml with the real DB credentials.
cat > "${CONFIG_DEST}/server.yaml" <<EOF
server:
  port: 8080
  log_level: "info"
  jwt_secret: "$(openssl rand -hex 32)"
  jwt_expiration_hours: 24

database:
  host: "127.0.0.1"
  port: 5432
  user: "${DB_USER}"
  password: "${DB_PASS}"
  dbname: "${DB_NAME}"
  sslmode: "disable"

redis:
  addr: "127.0.0.1:6379"
  password: ""
  db: 0

rules:
  directory: "${CONFIG_DEST}/rules"
EOF

# Copy agent config if it doesn't already exist.
if [[ ! -f "${CONFIG_DEST}/agent.yaml" ]]; then
    cp "${PROJECT_ROOT}/configs/agent.yaml" "${CONFIG_DEST}/agent.yaml"
    # Point agent at localhost server.
    sed -i 's|server_url: .*|server_url: "127.0.0.1:8080"|' "${CONFIG_DEST}/agent.yaml"
fi

chmod 640 "${CONFIG_DEST}/server.yaml"
chown root:crsp "${CONFIG_DEST}/server.yaml"

# ─── 9. Log directory ─────────────────────────────────────────────────────────
mkdir -p "${LOG_DIR}"
chown crsp:crsp "${LOG_DIR}"

# ─── 10. Systemd services ─────────────────────────────────────────────────────
info "Installing systemd service units..."
install -m 644 "${PROJECT_ROOT}/scripts/systemd/crsp-server.service" "${SYSTEMD_DIR}/crsp-server.service"
install -m 644 "${PROJECT_ROOT}/scripts/systemd/crsp-agent.service"  "${SYSTEMD_DIR}/crsp-agent.service"
systemctl daemon-reload

# ─── 11. Database migrations ──────────────────────────────────────────────────
info "Applying database schema migrations..."
PGPASSWORD="${DB_PASS}" psql \
    -h 127.0.0.1 -U "${DB_USER}" -d "${DB_NAME}" \
    -f "${PROJECT_ROOT}/database/migrations/000001_init_schema.up.sql"
info "Migrations applied successfully"

# ─── 12. Enable and start services ───────────────────────────────────────────
info "Enabling and starting services..."
systemctl enable --now crsp-server
sleep 2
systemctl enable --now crsp-agent

# ─── 13. Status summary ───────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  CRSP Installation Complete${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════${NC}"
echo ""
echo "  Server API:     http://$(hostname -I | awk '{print $1}'):8080"
echo "  Health check:   http://$(hostname -I | awk '{print $1}'):8080/api/v1/health"
echo "  WebSocket:      ws://$(hostname -I | awk '{print $1}'):8080/api/v1/ws"
echo ""
echo "  Config:         ${CONFIG_DEST}/"
echo "  Logs:           journalctl -u crsp-server -f"
echo "                  journalctl -u crsp-agent  -f"
echo ""
echo "  Service commands:"
echo "    sudo systemctl status crsp-server"
echo "    sudo systemctl status crsp-agent"
echo "    sudo systemctl restart crsp-server"
echo ""
echo "  DB password saved in: ${CONFIG_DEST}/server.yaml"
echo ""
