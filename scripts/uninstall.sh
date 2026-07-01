#!/usr/bin/env bash
# uninstall.sh — Removes CRSP from the server. Does NOT drop the database.

set -euo pipefail

[[ "$EUID" -ne 0 ]] && { echo "Run as root: sudo bash scripts/uninstall.sh"; exit 1; }

echo "[INFO] Stopping and disabling services..."
systemctl stop  crsp-server crsp-agent 2>/dev/null || true
systemctl disable crsp-server crsp-agent 2>/dev/null || true

echo "[INFO] Removing service files..."
rm -f /etc/systemd/system/crsp-server.service
rm -f /etc/systemd/system/crsp-agent.service
systemctl daemon-reload

echo "[INFO] Removing binaries..."
rm -f /usr/local/bin/crsp-server
rm -f /usr/local/bin/crsp-agent

echo ""
echo "[OK] CRSP uninstalled. Config and database have been preserved."
echo "     To remove config:   rm -rf /etc/crsp"
echo "     To drop database:   sudo -u postgres psql -c 'DROP DATABASE crsp;'"
