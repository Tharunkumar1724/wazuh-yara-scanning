#!/bin/bash
# Usage: [DAYS=2] yara_scan.sh [path ...]
RULES_DIR=/var/ossec/etc/shared/yara-rules
COMPILED=/var/ossec/var/yara-compiled.yarc
LOG=/var/ossec/logs/yara_scan.log
SEEN=/var/ossec/var/yara_seen.txt
YARAC=/usr/local/bin/yarac
YARA=/usr/local/bin/yara
EXT="-d filename= -d filepath= -d extension= -d filetype= -d owner="

TARGETS=("$@")
[ ${#TARGETS[@]} -eq 0 ] && TARGETS=(/tmp /var/tmp /dev/shm /home)

if [ ! -f "$COMPILED" ] || [ -n "$(find $RULES_DIR -newer $COMPILED -name '*.yar' -print -quit)" ]; then
  : > /var/ossec/var/yara_all.yar
  for f in $RULES_DIR/*.yar; do
    $YARAC $EXT "$f" /dev/null 2>/dev/null && echo "include \"$f\"" >> /var/ossec/var/yara_all.yar
  done
  $YARAC $EXT /var/ossec/var/yara_all.yar $COMPILED 2>>$LOG
fi

touch "$SEEN"
jesc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

EXCLUDES=( -path '*/Shuffle' -o -path '*/.cache' -o -path '*/node_modules' -o -path '/var/lib/docker' )
LIST=$(mktemp /var/ossec/var/yara_list.XXXXXX)
for t in "${TARGETS[@]}"; do
  [ -e "$t" ] || continue
  find "$t" \( "${EXCLUDES[@]}" \) -prune -o -type f -size -20M ${DAYS:+-mtime -$DAYS} -print 2>/dev/null
done > "$LIST"

$YARA -C -f -p 2 --scan-list $COMPILED "$LIST" 2>/dev/null | while read -r rule file; do
  [ -f "$file" ] || continue
  mt=$(stat -c %Y "$file" 2>/dev/null) || continue
  key="$rule|$file|$mt"
  grep -qxF -- "$key" "$SEEN" && continue
  echo "$key" >> "$SEEN"
  printf '{"yara_scan":{"rule":"%s","file":"%s"}}\n' "$rule" "$(jesc "$file")" >> "$LOG"
done
rm -f "$LIST"
