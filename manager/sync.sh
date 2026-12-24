#!/bin/bash
set -euo pipefail

WORK="${WORK:-/opt/yara-sync}"
REPO="${REPO:-https://github.com/Neo23x0/signature-base.git}"
CONTAINER="${CONTAINER:-single-node-wazuh.manager-1}"
GROUP="${1:-yara-test}"
DEST=/var/ossec/etc/shared/$GROUP/yara-rules
STAGE=$WORK/staging
REJECT=$WORK/rejected.log

# 1. PULL
if [ -d $WORK/signature-base ]; then
  git -C $WORK/signature-base pull --quiet
else
  git clone --depth 1 --quiet $REPO $WORK/signature-base
fi
COMMIT=$(git -C $WORK/signature-base rev-parse --short HEAD)

# 2. VALIDATE each rule file (externals defined so THOR-style rules compile)
rm -rf $STAGE && mkdir -p $STAGE && : > $REJECT
for f in $WORK/signature-base/yara/*.yar; do
  if yarac -d filename="" -d filepath="" -d extension="" -d filetype="" -d owner="" \
       "$f" /dev/null 2>>$REJECT; then
    cp "$f" $STAGE/
  else
    echo "REJECTED: $(basename $f)" >> $REJECT
  fi
done
(cd $STAGE && sha256sum *.yar > SHA256SUMS)
echo "$COMMIT" > $STAGE/VERSION

# 3. PUBLISH to the group folder
docker exec $CONTAINER mkdir -p $DEST
docker exec $CONTAINER sh -c "rm -rf $DEST/*"
docker cp $STAGE/. $CONTAINER:$DEST/
docker exec $CONTAINER chown -R wazuh:wazuh /var/ossec/etc/shared/$GROUP

echo "Published commit $COMMIT to $GROUP: $(ls $STAGE/*.yar | wc -l) files"
