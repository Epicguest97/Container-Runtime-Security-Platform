# Container Runtime Security Platform (CRSP)

A production-grade runtime security platform for monitoring Docker containers in real time, detecting suspicious behavior, and streaming security alerts to a live dashboard.

> Think: a lightweight combination of Falco + Sysdig Secure + Datadog Runtime Security — built from scratch in Go.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        Linux Host                               │
│                                                                 │
│  ┌──────────────┐    HTTP POST     ┌──────────────────────────┐ │
│  │  CRSP Agent  │ ───────────────► │     CRSP Server          │ │
│  │              │                  │                          │ │
│  │ • Docker SDK │                  │ • Gin REST API           │ │
│  │ • /proc scan │                  │ • Rule Engine (7 rules)  │ │
│  │ • cgroup map │                  │ • WebSocket Hub          │ │
│  └──────────────┘                  │ • Redis Pub/Sub          │ │
│                                    │ • PostgreSQL persistence │ │
│  /var/run/docker.sock              └──────────┬───────────────┘ │
│  /proc/<pid>/cgroup                           │                 │
│  /proc/<pid>/cmdline                          │ WebSocket       │
└───────────────────────────────────────────────┼─────────────────┘
                                                │
                                    ┌───────────▼───────────┐
                                    │   React Dashboard     │
                                    │   (Milestone 6 →)     │
                                    └───────────────────────┘
```

### Components

| Component | Language | Role |
|-----------|----------|------|
| `crsp-agent` | Go | Collector daemon: Docker events + procfs process monitor |
| `crsp-server` | Go/Gin | API server: REST + WebSocket + Rule Engine |
| PostgreSQL 16 | SQL | Persistent storage for events, alerts, containers, processes |
| Redis 7 | In-memory | Pub/Sub fanout, container cache, live counters |
| React Frontend | TypeScript | Real-time dashboard (Milestone 6) |

---

## Quick Start — Direct Installation on Linux Server

### Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| Linux (Ubuntu 22.04+ recommended) | Kernel ≥ 5.15 | For cgroup v2 and future eBPF support |
| Go | ≥ 1.21 | [Download](https://go.dev/dl/) |
| PostgreSQL | ≥ 15 | Direct install |
| Redis | ≥ 7 | Direct install |
| Docker Engine | ≥ 24 | Required on the host being monitored |

### Option A — Automated Install (Ubuntu 22.04+)

```bash
git clone https://github.com/your-org/crsp.git
cd crsp
sudo bash scripts/install.sh
```

The script installs PostgreSQL and Redis via apt, builds the Go binaries, generates a random database password, writes config to `/etc/crsp/`, applies migrations, and starts both systemd services.

### Option B — Manual Step-by-Step

#### 1. Install PostgreSQL and Redis

```bash
sudo apt update
sudo apt install -y postgresql redis-server
sudo systemctl enable --now postgresql redis-server
```

#### 2. Create the database

```bash
sudo -u postgres psql -c "CREATE ROLE crsp LOGIN PASSWORD 'yourpassword';"
sudo -u postgres psql -c "CREATE DATABASE crsp OWNER crsp;"
```

#### 3. Clone and build

```bash
git clone https://github.com/your-org/crsp.git
cd crsp
make build
```

Binaries are output to `bin/server` and `bin/agent`.

#### 4. Configure

Copy the example configs and edit with your database credentials:

```bash
sudo mkdir -p /etc/crsp
sudo cp configs/server.yaml /etc/crsp/server.yaml
sudo cp configs/agent.yaml  /etc/crsp/agent.yaml
sudo nano /etc/crsp/server.yaml   # set DB password and JWT secret
```

Generate a secure JWT secret:
```bash
openssl rand -hex 32
```

#### 5. Apply database migrations

```bash
DATABASE_URL="postgres://crsp:yourpassword@127.0.0.1/crsp?sslmode=disable" \
  make db-migrate
```

Or directly:
```bash
psql "postgres://crsp:yourpassword@127.0.0.1/crsp" \
  -f database/migrations/000001_init_schema.up.sql
```

#### 6. Install and start services

```bash
sudo make install
sudo systemctl enable --now crsp-server
sudo systemctl enable --now crsp-agent
```

#### 7. Verify

```bash
curl http://127.0.0.1:8080/api/v1/health
# {"status":"ok","db":"ok","redis":"ok","time":"..."}

curl http://127.0.0.1:8080/api/v1/stats
# {"alerts_total":0,"events_total":0,"rules_registered":7,"ws_clients":0}
```

---

## Development (No systemd)

Run server and agent directly in two terminals:

```bash
# Terminal 1 — server (requires PostgreSQL + Redis running)
make run-server

# Terminal 2 — agent (requires Docker socket + Linux /proc)
make run-agent
```

---

## REST API Reference

All endpoints except health require `Authorization: Bearer <JWT>` (JWT auth added in Milestone 8).

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/health` | Liveness probe with DB and Redis status |
| `GET` | `/api/v1/stats` | Live counters: events, alerts, WS clients, rules |
| `GET` | `/api/v1/containers` | List active containers (`?status=running`) |
| `GET` | `/api/v1/containers/:id` | Get single container detail |
| `GET` | `/api/v1/containers/:id/processes` | List container processes |
| `GET` | `/api/v1/events` | Paginated event log (`?container_id=&limit=50&offset=0`) |
| `GET` | `/api/v1/alerts` | Paginated alerts (`?severity=CRITICAL&limit=50`) |
| `PATCH` | `/api/v1/alerts/:id/status` | Update alert status (OPEN/RESOLVED/MUTED) |
| `GET` | `/api/v1/ws` | WebSocket — real-time event and alert streaming |
| `POST` | `/api/v1/agent/sync` | Agent: push active container snapshot |
| `POST` | `/api/v1/agent/events` | Agent: push individual event |

---

## WebSocket Protocol

Connect to `ws://<host>:8080/api/v1/ws`

**Subscribe to topics:**
```json
{ "type": "subscribe", "topic": "alerts" }
{ "type": "subscribe", "topic": "events" }
{ "type": "subscribe", "topic": "container:abc123" }
```

**Heartbeat:**
```json
// Client → Server
{ "type": "ping" }
// Server → Client
{ "type": "pong", "timestamp": "2026-07-01T18:00:00Z" }
```

**Alert payload example:**
```json
{
  "type": "alerts",
  "topic": "alerts",
  "timestamp": "2026-07-01T18:00:00Z",
  "data": {
    "id": "alert-evt-001",
    "rule_id": "rule.proc.reverse_shell",
    "title": "Reverse Shell Detected",
    "severity": "CRITICAL",
    "container_id": "abc123...",
    "status": "OPEN"
  }
}
```

---

## Built-in Security Rules

| Rule ID | Severity | What It Detects |
|---------|----------|-----------------|
| `rule.proc.reverse_shell` | CRITICAL | bash/sh/nc/python/perl/socat/ruby reverse shells |
| `rule.proc.crypto_miner` | CRITICAL | xmrig, cpuminer, stratum protocol |
| `rule.proc.suspicious_binary` | HIGH | Execution from /tmp, /dev/shm, /var/tmp |
| `rule.proc.privilege_escalation` | HIGH | sudo, su, pkexec, passwd inside container |
| `rule.docker.dangerous_event` | HIGH | Docker exec_create, exec_start |
| `rule.file.sensitive_write` | HIGH | Writes to /etc/passwd, /etc/shadow, ~/.ssh/ |
| `rule.proc.shell_spawn` | MEDIUM | Interactive shells spawned inside containers |

---

## Service Management

```bash
# View logs
sudo journalctl -u crsp-server -f
sudo journalctl -u crsp-agent  -f

# Restart
sudo systemctl restart crsp-server
sudo systemctl restart crsp-agent

# Status
sudo systemctl status crsp-server
sudo systemctl status crsp-agent

# Stop
sudo systemctl stop crsp-server crsp-agent
```

---

## Repository Structure

```
.
├── Makefile                          # Build, test, install targets
├── backend/
│   ├── cmd/
│   │   ├── agent/main.go             # Agent entrypoint
│   │   └── server/main.go            # Server entrypoint
│   ├── internal/
│   │   ├── api/handlers.go           # HTTP handlers
│   │   ├── config/config.go          # YAML config loading
│   │   ├── database/database.go      # pgxpool + migrations
│   │   ├── logger/logger.go          # zerolog structured logging
│   │   ├── middleware/middleware.go   # CORS, rate limiter, request logger
│   │   ├── models/                   # Domain types
│   │   ├── repositories/             # DB access layer (pgx)
│   │   └── services/                 # Business logic + async event batcher
│   └── pkg/
│       ├── monitor/
│       │   ├── container/monitor.go  # Docker SDK event listener
│       │   └── process/monitor.go    # /proc + cgroup process monitor
│       ├── redisclient/client.go     # Redis pub/sub, cache, counters
│       ├── ruleengine/
│       │   ├── engine.go             # RulePlugin interface + engine
│       │   ├── rules.go              # 7 built-in detection rules
│       │   └── engine_test.go        # 16 unit tests
│       └── websocket/hub.go          # WebSocket Hub
├── configs/
│   ├── server.yaml                   # Server configuration
│   └── agent.yaml                    # Agent configuration
├── database/
│   └── migrations/
│       ├── 000001_init_schema.up.sql
│       └── 000001_init_schema.down.sql
└── scripts/
    ├── install.sh                    # One-shot automated installer
    ├── uninstall.sh                  # Clean removal
    ├── bootstrap.sh                  # Dev environment setup
    └── systemd/
        ├── crsp-server.service       # Systemd unit: server
        └── crsp-agent.service        # Systemd unit: agent (runs as root)
```

---

## Development Milestones

| # | Status | Milestone |
|---|--------|-----------|
| 1 | ✅ | Foundations: Docker monitoring, config, logging |
| 2 | ✅ | Database layer: PostgreSQL repositories, REST API |
| 3 | ✅ | Process monitoring: /proc + cgroup container mapping |
| 4 | ✅ | Redis pub/sub + WebSocket real-time streaming |
| 5 | ✅ | Rule engine + 7 built-in detection rules |
| 6 | 🔜 | React dashboard (TypeScript + TailwindCSS) |
| 7 | 🔜 | Network monitoring + eBPF collector (optional) |
| 8 | 🔜 | JWT authentication + RBAC |
| 9 | 🔜 | Production hardening |
