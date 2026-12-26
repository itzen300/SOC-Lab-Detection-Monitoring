#!/usr/bin/env bash
# Bring up a single-node Wazuh stack (manager, indexer, dashboard) with Docker Compose.
# Pinned to a tested upstream tag so the lab is reproducible.
set -euo pipefail

WAZUH_DOCKER_TAG="${WAZUH_DOCKER_TAG:-v4.14.12}"
LAB_DIR="${LAB_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.lab}"

need() { command -v "$1" >/dev/null 2>&1 || { echo "error: '$1' is required" >&2; exit 1; }; }
need git
need docker
docker compose version >/dev/null 2>&1 || { echo "error: 'docker compose' plugin is required" >&2; exit 1; }

# The Wazuh indexer (OpenSearch) refuses to start with a low mmap limit.
current="$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)"
if [ "$current" -lt 262144 ]; then
  echo "vm.max_map_count is $current, need 262144. Run:" >&2
  echo "  sudo sysctl -w vm.max_map_count=262144" >&2
  exit 1
fi

mkdir -p "$LAB_DIR"
if [ ! -d "$LAB_DIR/wazuh-docker" ]; then
  git clone --depth 1 --branch "$WAZUH_DOCKER_TAG" https://github.com/wazuh/wazuh-docker.git "$LAB_DIR/wazuh-docker"
fi

cd "$LAB_DIR/wazuh-docker/single-node"
if [ ! -d config/wazuh_indexer_ssl_certs ]; then
  docker compose -f generate-indexer-certs.yml run --rm generator
fi
docker compose up -d

cat <<MSG

Wazuh is starting (allow a few minutes).
  Dashboard : https://localhost   (user: admin)
  Indexer   : https://localhost:9200
  Agents    : manager ports 1514 and 1515 on this host

The upstream compose file ships DEFAULT credentials. That is acceptable only
because the lab network is isolated. Before exposing anything, change them
(see docs/runbook.md, "Credentials").
MSG
