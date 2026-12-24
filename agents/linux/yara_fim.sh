#!/bin/bash
# Wazuh active response: scan the file that syscheck reported
read -r INPUT
FILE=$(printf '%s' "$INPUT" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["parameters"]["alert"]["syscheck"]["path"])' 2>/dev/null)
if [ -n "$FILE" ] && [ -f "$FILE" ]; then
  /var/ossec/active-response/bin/yara_scan.sh "$FILE"
fi
exit 0
