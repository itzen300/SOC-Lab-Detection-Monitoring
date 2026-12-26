#!/usr/bin/env bash
# Copy custom rules into the running manager, validate them, and restart analysisd.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_DIR="${LAB_DIR:-$ROOT/.lab}/wazuh-docker/single-node"
RULES="${1:-$ROOT/rules/local_rules.xml}"

[ -f "$RULES" ] || { echo "error: $RULES not found" >&2; exit 1; }
python3 -c "import sys, xml.dom.minidom as m; m.parse(sys.argv[1])" "$RULES" \
  || { echo "error: rules file is not well-formed XML" >&2; exit 1; }

cd "$COMPOSE_DIR"
cid="$(docker compose ps -q wazuh.manager)"
[ -n "$cid" ] || { echo "error: wazuh.manager container is not running" >&2; exit 1; }

docker cp "$RULES" "$cid:/var/ossec/etc/rules/local_rules.xml"
docker exec "$cid" chown root:wazuh /var/ossec/etc/rules/local_rules.xml
docker exec "$cid" chmod 660 /var/ossec/etc/rules/local_rules.xml
docker exec "$cid" /var/ossec/bin/wazuh-analysisd -t
docker exec "$cid" /var/ossec/bin/wazuh-control restart
echo "rules deployed and manager restarted"
