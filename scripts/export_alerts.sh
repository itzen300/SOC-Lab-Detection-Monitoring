#!/usr/bin/env bash
# Export the manager's raw alerts.json for offline evaluation (no indexer credentials needed).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_DIR="${LAB_DIR:-$ROOT/.lab}/wazuh-docker/single-node"
OUT="${1:-$ROOT/data/alerts_export.json}"

cd "$COMPOSE_DIR"
cid="$(docker compose ps -q wazuh.manager)"
[ -n "$cid" ] || { echo "error: wazuh.manager container is not running" >&2; exit 1; }
docker cp "$cid:/var/ossec/logs/alerts/alerts.json" "$OUT"
echo "exported to $OUT ($(wc -l < "$OUT") alerts)"
