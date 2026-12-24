#!/bin/bash
# Usage: promote.sh <source-group> <destination-group>
set -euo pipefail
CONTAINER="${CONTAINER:-single-node-wazuh.manager-1}"
SRC=${1:?source group}
DST=${2:?destination group}
BASE=/var/ossec/etc/shared

docker exec $CONTAINER /var/ossec/bin/agent_groups -a -g "$DST" -q 2>/dev/null || true
docker exec $CONTAINER sh -c "mkdir -p $BASE/$DST/yara-rules && rm -rf $BASE/$DST/yara-rules/* && cp -a $BASE/$SRC/yara-rules/. $BASE/$DST/yara-rules/ && cp $BASE/$SRC/agent.conf $BASE/$DST/agent.conf && chown -R wazuh:wazuh $BASE/$DST"
echo "Promoted $SRC -> $DST, rules version: $(docker exec $CONTAINER cat $BASE/$DST/yara-rules/VERSION)"
