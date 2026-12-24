# YARA Malware Scanning on Wazuh Agents with No Internet: Complete Implementation Guide

Everything in this guide was built and tested in our lab on Wazuh 4.14.4 (Docker single-node manager) with an Ubuntu 22.04 Linux agent. Commands are copy-paste ready. Where a value is specific to our lab, it is marked.

## 1. What this is and what it is used for

YARA is a tool that scans files against pattern rules to find malware. Wazuh is our monitoring platform. Together they give us file-level malware detection on endpoints.

The problem: client endpoints have no internet access, so they cannot download YARA rules or install YARA themselves.

The solution: the Wazuh manager does all the internet work. It downloads the public rule set (Neo23x0 signature-base), checks every rule compiles, and publishes the rules to an agent group. The agents receive the rules from the manager through normal Wazuh group sync, scan locally, and send detections back to the manager as alerts.

Result: a client endpoint needs no internet for rules. New rules arrive automatically, bad rules are rejected before they reach anyone, and every detection appears as an alert in the Wazuh dashboard (rule 100950, level 12).

## 2. Architecture

```
GitHub (signature-base)
   |  nightly 01:00 (cron on manager host)
   v
MANAGER HOST: sync.sh
   pull  ->  validate each rule with yarac  ->  publish to group folder
   |
   v
Wazuh group "yara-test"  (later: yara-region1, yara-all via promote.sh)
   |  Wazuh group sync (no internet needed on the agent)
   v
AGENT: /var/ossec/etc/shared/yara-rules/*.yar
   |
   +-- Daily timer   : scan files changed in last 2 days
   +-- Weekly timer  : scan all files (size and path limits)
   +-- Boot trigger  : 10 minutes after boot
   +-- FIM trigger   : scan a file the moment it appears in /tmp, /var/tmp, /dev/shm
   |
   v
/var/ossec/logs/yara_scan.log (JSON)  ->  Wazuh agent  ->  Manager
   |
   v
Rule 100950  ->  Alert in dashboard
```

## 3. What we achieved

| Piece | Status |
| --- | --- |
| Nightly pull, validate and publish on the manager | Working (749 rule files, 0 rejected) |
| Rule delivery to agents through a group | Working |
| Scan wrapper with de-duplication and CPU limits | Working |
| Daily, weekly and boot scans | Working |
| FIM-triggered scan on new files in /tmp | Working (alert reached the manager) |
| Alert rule 100950 on the manager | Working |
| Offline .deb package of YARA 4.5.2 plus scripts | Builds and installs (not tested on a fully offline machine) |
| Staged rollout with promote.sh | Working (tested to yara-region1) |

Performance in our lab: daily scan about 1 second, full scan about 12 seconds.

## 4. Prerequisites

- A Wazuh manager and at least one agent (Wazuh 4.14.4 in our lab).

- Two machines, and the prompt tells you which one you are on. Mixing them up was our most common mistake.

| Machine | Our prompt | What runs here |
| --- | --- | --- |
| Manager host | wazuh@wazuh | Docker, manager container, sync.sh, promote.sh, cron |
| Agent / endpoint | opent@opent | Wazuh agent, YARA, scan scripts, systemd timers |

- Values to change for your environment: container name single-node-wazuh.manager-1, group yara-test, agent ID 012, manager config path /home/wazuh/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf.

- Edit files with nano and no sudo inside folders you own. Using sudo nano creates root-owned files that your user cannot chmod later.

- Paste long scripts into nano, not into a terminal heredoc. Long heredocs got scrambled twice and gave scripts that still passed bash -n. After saving, always check the line count and last line.

## 5. Phase 1: Manager host

### Step 1.1: Build YARA 4.5.2

Ubuntu 22.04 ships YARA 4.1.3, which cannot compile the newer rules (they use iequals and icontains). Build 4.5.2 from source.

```
sudo apt install -y git automake libtool make gcc pkg-config libssl-dev libjansson-dev libmagic-dev curl
cd /tmp
curl -L -o yara.tar.gz https://github.com/VirusTotal/yara/archive/refs/tags/v4.5.2.tar.gz
tar xzf yara.tar.gz && cd yara-4.5.2
./bootstrap.sh
./configure --with-crypto --enable-magic
make -j$(nproc)
sudo make install
sudo ldconfig
hash -r
which yara; yara --version
```

Expected: /usr/local/bin/yara and 4.5.2. If which yara shows /usr/bin/yara, run sudo apt remove -y yara and hash -r. Delete the build folder afterwards (rm -rf /tmp/yara-4.5.2 /tmp/yara.tar.gz), or its fuzzer test files will trigger alerts on agents.

### Step 1.2: Create the agent group

```
docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_groups -a -g yara-test -q
docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_groups -l
```

"Group already exists" is fine.

### Step 1.3: Create the sync script

```
sudo mkdir -p /opt/yara-sync
sudo chown $USER:$USER /opt/yara-sync
nano /opt/yara-sync/sync.sh
```

Use the root path /opt, not ~/opt. Paste:

```
#!/bin/bash
set -euo pipefail

WORK=/opt/yara-sync
REPO=https://github.com/Neo23x0/signature-base.git
CONTAINER=single-node-wazuh.manager-1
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
```

```
chmod +x /opt/yara-sync/sync.sh
/opt/yara-sync/sync.sh yara-test
cat /opt/yara-sync/rejected.log
```

Expected: Published commit ... to yara-test: 749 files (the count can change upstream) and an empty rejected.log. If files are rejected, check the YARA version first.

### Step 1.4: Schedule the sync

Cron needs a PATH that includes /usr/local/bin, or it picks the wrong yarac.

```
sudo tee /etc/cron.d/yara-sync > /dev/null <<'EOF'
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 1 * * * wazuh /opt/yara-sync/sync.sh yara-test >> /var/log/yara-sync.log 2>&1
EOF
sudo touch /var/log/yara-sync.log && sudo chown wazuh /var/log/yara-sync.log
id wazuh | grep docker
```

The wazuh user must be in the docker group (sudo usermod -aG docker wazuh if not). Check /var/log/yara-sync.log the next morning. In our lab it showed Published commit de3c725 to yara-test: 749 files from the 01:00 run.

### Step 1.5: Forward the YARA log to the manager

```
docker exec -it single-node-wazuh.manager-1 bash -c 'cat > /var/ossec/etc/shared/yara-test/agent.conf <<EOF
<agent_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/ossec/logs/yara_scan.log</location>
  </localfile>
</agent_config>
EOF
chown wazuh:wazuh /var/ossec/etc/shared/yara-test/agent.conf'
```

sync.sh only clears the yara-rules/ subfolder, so this file survives every sync.

### Step 1.6: Add the alert rule

First see which IDs are taken:

```
docker exec single-node-wazuh.manager-1 grep -rhoE 'id="1009[0-9]{2}"' /var/ossec/etc/rules/ | sort | uniq -c
```

Our lab already used 100900 in cdb1.xml. A duplicate ID makes Wazuh silently ignore the new rule, so we use 100950. Add this to /var/ossec/etc/rules/local_rules.xml inside the container:

```
<group name="yara,">
  <rule id="100950" level="12">
    <decoded_as>json</decoded_as>
    <field name="yara_scan.rule" type="pcre2">.+</field>
    <description>YARA match: $(yara_scan.rule) in $(yara_scan.file)</description>
  </rule>
</group>
```

Test in wazuh-logtest (no duplicate warning, phase 3 shows rule 100950, level 12), then restart:

```
docker exec -it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
```

Paste this line:

```
{"yara_scan":{"rule":"SUSP_Just_EICAR","file":"/tmp/scantest/eicar.txt"}}
```

```
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

Level 12 sends email if mail is configured. Lower the level, or add <options>no_email_log</options>, if you do not want that.

### Step 1.7: Enroll the agent in the group

```
docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_groups -a -i 012 -g yara-test -q
```

## 6. Phase 2: Agent (endpoint)

### Step 2.1: Confirm the rules arrived

Group sync can take a few minutes. The folder is root-only, so use sudo.

```
sudo find /var/ossec/etc/shared -name "*.yar" | wc -l
```

Expected: about 749, under /var/ossec/etc/shared/yara-rules/. If 0, run sudo systemctl restart wazuh-agent.

### Step 2.2: Install YARA 4.5.2

On an agent with internet, repeat Step 1.1. For no-internet endpoints use the .deb package in Phase 5. Check:

```
which yara; yara --version
```

Expected: /usr/local/bin/yara and 4.5.2. The agent version must match the version used for validation. If an older apt yara exists, remove it (sudo apt remove -y yara).

### Step 2.3: Create the scan wrapper

```
sudo nano /var/ossec/active-response/bin/yara_scan.sh
```

Paste:

```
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
```

```
sudo chmod 750 /var/ossec/active-response/bin/yara_scan.sh
sudo chown root:wazuh /var/ossec/active-response/bin/yara_scan.sh
sudo bash -n /var/ossec/active-response/bin/yara_scan.sh && echo "SYNTAX OK"
sudo wc -l /var/ossec/active-response/bin/yara_scan.sh
sudo tail -1 /var/ossec/active-response/bin/yara_scan.sh
```

Expected: about 40 lines, and the last line is rm -f "$LIST". A shorter file means the paste was cut off.

Important: the working files (yara_all.yar, the file list) live in /var/ossec/var/, not /tmp. Wazuh monitors /tmp in real time, so temp files there would re-trigger the scan in an endless loop.

What the wrapper does:

- Compiles all rules into one file, and recompiles only when a rule file is newer.

- Skips any rule file that fails to compile, so one bad file never breaks the scan.

- Builds a file list and scans it in one YARA process. One process per file took over 7 minutes; this takes seconds.

- Skips files over 20 MB and noisy paths. Edit EXCLUDES for each client (the Shuffle entry is specific to our lab).

- De-duplicates by rule, file and modified time, so only new or changed files alert.

- If DAYS is set, only files modified in the last DAYS days are scanned.

### Step 2.4: Test detection

```
mkdir -p /tmp/scantest
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/scantest/eicar.txt
sudo /var/ossec/active-response/bin/yara_scan.sh /tmp/scantest
sudo tail -2 /var/ossec/logs/yara_scan.log
```

The first run compiles everything and can take a minute or two. Expected: SUSP_Just_EICAR for the file. Then, on the manager host:

```
docker exec single-node-wazuh.manager-1 grep '"id":"100950"' /var/ossec/logs/alerts/alerts.json | tail -2
```

Or search the dashboard for rule.id:100950. De-duplication test: run the scan twice and compare sudo wc -l /var/ossec/logs/yara_scan.log. The count must not rise the second time. touch the file to make it "new" again. Clean up with rm -rf /tmp/scantest.

## 7. Phase 3: Schedules and log rotation (agent)

The daily scan checks only recently changed files. The weekly scan checks everything within the same limits.

```
sudo tee /etc/systemd/system/yara-scan.service > /dev/null <<'EOF'
[Unit]
Description=YARA scan (Wazuh) - daily, recent files

[Service]
Type=oneshot
Environment=DAYS=2
Nice=15
IOSchedulingClass=idle
CPUQuota=50%
ExecStart=/usr/bin/flock -n /run/yara-scan.lock /var/ossec/active-response/bin/yara_scan.sh
EOF

sudo tee /etc/systemd/system/yara-scan.timer > /dev/null <<'EOF'
[Unit]
Description=Run YARA scan daily and after boot

[Timer]
OnBootSec=10min
OnCalendar=*-*-* 02:00:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
EOF

sudo tee /etc/systemd/system/yara-scan-full.service > /dev/null <<'EOF'
[Unit]
Description=YARA full scan (weekly)

[Service]
Type=oneshot
Nice=15
IOSchedulingClass=idle
CPUQuota=50%
ExecStart=/usr/bin/flock -n /run/yara-scan.lock /var/ossec/active-response/bin/yara_scan.sh
EOF

sudo tee /etc/systemd/system/yara-scan-full.timer > /dev/null <<'EOF'
[Unit]
Description=Weekly YARA full scan

[Timer]
OnCalendar=Sun *-*-* 03:00:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
EOF

sudo tee /etc/logrotate.d/yara-scan > /dev/null <<'EOF'
/var/ossec/logs/yara_scan.log {
    weekly
    rotate 4
    compress
    missingok
    notifempty
    copytruncate
}
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now yara-scan.timer yara-scan-full.timer
systemctl list-timers 'yara-scan*'
```

Notes:

- enable --now on the daily timer runs one scan immediately if the machine booted more than 10 minutes ago. That is normal.

- flock -n stops two scans overlapping. Nice, idle IO and CPUQuota keep the machine responsive.

- Persistent=true runs a missed scan after the next boot. RandomizedDelaySec stops every endpoint scanning at the same moment.

- Ctrl+C on systemctl start only stops the waiting, not the scan. Use sudo systemctl stop yara-scan.service. A running oneshot service also makes the timer show NEXT n/a until it finishes.

## 8. Phase 4: FIM-triggered scan

When Wazuh file integrity monitoring sees a new or changed file in /tmp, /var/tmp or /dev/shm, the manager tells the agent to scan that one file immediately.

Agent: create the trigger script.

```
sudo nano /var/ossec/active-response/bin/yara_fim.sh
```

```
#!/bin/bash
# Wazuh active response: scan the file that syscheck reported
read -r INPUT
FILE=$(printf '%s' "$INPUT" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["parameters"]["alert"]["syscheck"]["path"])' 2>/dev/null)
if [ -n "$FILE" ] && [ -f "$FILE" ]; then
  /var/ossec/active-response/bin/yara_scan.sh "$FILE"
fi
exit 0
```

```
sudo chmod 750 /var/ossec/active-response/bin/yara_fim.sh
sudo chown root:wazuh /var/ossec/active-response/bin/yara_fim.sh
sudo bash -n /var/ossec/active-response/bin/yara_fim.sh && echo "SYNTAX OK"
which python3
```

Manager host: find the config file that the container mounts, because edits made inside the container are lost on restart.

```
docker inspect single-node-wazuh.manager-1 --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}'
```

In our lab the file is /home/wazuh/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf. Add this inside an <ossec_config> block:

```
<command>
  <name>yara_fim</name>
  <executable>yara_fim.sh</executable>
  <timeout_allowed>no</timeout_allowed>
</command>

<active-response>
  <command>yara_fim</command>
  <location>local</location>
  <rules_id>100300,100301</rules_id>
</active-response>
```

Which rule IDs? The active response must listen to the rule that actually fires for a new file. Stock Wazuh uses 550 (file modified) and 554 (file added). Our lab already had custom rules 100300 and 100301 that match files under /tmp, /var/tmp, /dev/shm and /var/www, so those are the ones that fire there. If you listen to 550,554 and a child rule fires instead, nothing triggers. Check your own with a test file and alerts.json.

```
docker restart single-node-wazuh.manager-1
```

Test on the agent (use a new file name each time, because the de-duplication list remembers old ones):

```
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/fimtest1.txt
sleep 30
sudo tail -3 /var/ossec/logs/yara_scan.log
sudo grep -c . /var/ossec/logs/active-responses.log
sleep 30
sudo grep -c . /var/ossec/logs/active-responses.log
rm -f /tmp/fimtest*.txt
```

Expected: SUSP_Just_EICAR for /tmp/fimtest1.txt, and the two line counts equal or off by one. A count that keeps climbing means a feedback loop. If it does, remove the <active-response> block and restart the manager. In our lab the loop was caused by temp files in /tmp and is fixed by the /var/ossec/var/ paths in the wrapper.

When it works, the manager host also shows the alert:

```
docker exec single-node-wazuh.manager-1 grep fimtest1 /var/ossec/logs/alerts/alerts.json | grep -c '"id":"100950"'
```

Existing YARA setup in our lab: the manager already had an older, tutorial-style yara_linux active response (script yara.sh, rules 100300 and 100301, binary /usr/bin/yara, rules file my_rules.yarc). It errors on agent 012 because we removed the old apt YARA, and it fires on the same events as ours. Both can run side by side. Do not restore /usr/bin/yara with a symlink, because the old compiled rules file was built with another YARA version. Ask the owner whether to retire it. If your environment has no old setup, ignore this paragraph.

## 9. Phase 5: Offline package for no-internet endpoints

Build the package once on a machine with internet (Ubuntu 22.04 x86_64). It bundles static YARA 4.5.2, both scripts, the systemd units and log rotation. Endpoints install it with one command and need no internet for it.

Build the static binaries:

```
cd /tmp
curl -L -o yara.tar.gz https://github.com/VirusTotal/yara/archive/refs/tags/v4.5.2.tar.gz
rm -rf yara-4.5.2 && tar xzf yara.tar.gz && cd yara-4.5.2
./bootstrap.sh
./configure --with-crypto --enable-magic --disable-shared
make -j$(nproc)
./yara --version
```

--disable-shared makes yara and yarac self-contained, so no YARA library is needed on endpoints.

Assemble and build the package (run on the agent that already has the scripts and units from Phases 2 to 4):

```
cd ~ && rm -rf yara-pkg
mkdir -p yara-pkg/DEBIAN yara-pkg/usr/local/bin yara-pkg/var/ossec/active-response/bin yara-pkg/etc/systemd/system yara-pkg/etc/logrotate.d
cp /tmp/yara-4.5.2/yara /tmp/yara-4.5.2/yarac yara-pkg/usr/local/bin/
sudo cp /var/ossec/active-response/bin/yara_scan.sh /var/ossec/active-response/bin/yara_fim.sh yara-pkg/var/ossec/active-response/bin/
cp /etc/systemd/system/yara-scan.service /etc/systemd/system/yara-scan.timer /etc/systemd/system/yara-scan-full.service /etc/systemd/system/yara-scan-full.timer yara-pkg/etc/systemd/system/
cp /etc/logrotate.d/yara-scan yara-pkg/etc/logrotate.d/

# the scripts were copied with sudo, so make them readable for the build
sudo chown -R $USER:$USER yara-pkg
chmod 755 yara-pkg/var/ossec/active-response/bin/*.sh

cat > yara-pkg/DEBIAN/control <<'EOF'
Package: wazuh-yara-scanner
Version: 1.0.1
Architecture: amd64
Maintainer: SOC Team <soc@example.com>
Depends: libssl3, libjansson4, libmagic1
Description: YARA 4.5.2 and scan wrapper for Wazuh agents (offline install)
EOF

cat > yara-pkg/DEBIAN/postinst <<'EOF'
#!/bin/sh
set -e
S=/var/ossec/active-response/bin
chmod 750 $S/yara_scan.sh $S/yara_fim.sh
if getent group wazuh >/dev/null; then chown root:wazuh $S/yara_scan.sh $S/yara_fim.sh; fi
systemctl daemon-reload
systemctl enable --now yara-scan.timer yara-scan-full.timer || true
EOF
chmod 755 yara-pkg/DEBIAN/postinst

dpkg-deb --root-owner-group --build yara-pkg wazuh-yara-scanner_1.0.1_amd64.deb
dpkg-deb -c wazuh-yara-scanner_1.0.1_amd64.deb
rm -rf /tmp/yara-4.5.2 /tmp/yara.tar.gz
```

The listing should show usr/local/bin/yara, yarac, both scripts, four systemd units and the logrotate file. Two mistakes we made: forgetting the logrotate file, and building without making the sudo-copied scripts readable (tar: Permission denied).

Install on an endpoint (copy the file by USB, internal share or deployment tool):

```
sudo apt install ./wazuh-yara-scanner_1.0.1_amd64.deb
/usr/local/bin/yara --version
systemctl list-timers 'yara-scan*'
```

Requirements on each endpoint: Ubuntu 22.04 or compatible, the Wazuh agent already installed (the scripts live under /var/ossec), and the agent enrolled in the right group. If the install fails on a missing libssl3, libjansson4 or libmagic1, put those packages in your internal repo. We did not test this on a fully offline machine, so do that before the first real rollout.

The rules are not in the package. They arrive through the group, so rule updates never need a new package. Raise the package version only when the scripts or YARA change.

## 10. Phase 6: Staged rollout with promote.sh

Only yara-test updates automatically. Other groups get rules only when you promote them, so production never receives rules that skipped testing.

Manager host:

```
nano /opt/yara-sync/promote.sh
```

```
#!/bin/bash
# Usage: promote.sh <source-group> <destination-group>
set -euo pipefail
CONTAINER=single-node-wazuh.manager-1
SRC=${1:?source group}
DST=${2:?destination group}
BASE=/var/ossec/etc/shared

docker exec $CONTAINER /var/ossec/bin/agent_groups -a -g "$DST" -q 2>/dev/null || true
docker exec $CONTAINER sh -c "mkdir -p $BASE/$DST/yara-rules && rm -rf $BASE/$DST/yara-rules/* && cp -a $BASE/$SRC/yara-rules/. $BASE/$DST/yara-rules/ && cp $BASE/$SRC/agent.conf $BASE/$DST/agent.conf && chown -R wazuh:wazuh $BASE/$DST"
echo "Promoted $SRC -> $DST, rules version: $(docker exec $CONTAINER cat $BASE/$DST/yara-rules/VERSION)"
```

```
chmod +x /opt/yara-sync/promote.sh
wc -l /opt/yara-sync/promote.sh
bash -n /opt/yara-sync/promote.sh && echo "SYNTAX OK"
/opt/yara-sync/promote.sh yara-test yara-region1
docker exec single-node-wazuh.manager-1 ls /var/ossec/etc/shared/yara-region1
```

Expected: 11 lines, Promoted yara-test -> yara-region1, rules version: ..., and agent.conf plus yara-rules in the listing. If chmod says "Operation not permitted", the file is root-owned: run sudo chown wazuh:wazuh /opt/yara-sync/promote.sh.

Recommended flow:

- yara-test updates itself nightly.

- Watch it for a few days for false positives and scan time.

- Promote to a region: /opt/yara-sync/promote.sh yara-test yara-region1.

- After a clean week, promote to everyone: /opt/yara-sync/promote.sh yara-test yara-all.

- Assign an agent: docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_groups -a -i <ID> -g yara-region1 -q.

Do not reuse groups that already hold other agents (in our lab yara-base, yara-app, yara-web). Use new group names.

## 11. Phase 7: Firewalled sites (hosted copy)

If the manager cannot reach GitHub, mirror the repository on a server the manager can reach. On a machine with internet:

```
git clone --mirror https://github.com/Neo23x0/signature-base.git
```

Push that mirror to your internal Git server and refresh it on a schedule. Then change one line in sync.sh:

```
REPO=https://your-internal-git/signature-base.git
```

Everything else stays the same.

## 12. Verification checklist

| # | Check | Expected |
| --- | --- | --- |
| 1 | yara --version on both machines | 4.5.2 |
| 2 | cat /opt/yara-sync/rejected.log | Empty |
| 3 | cat /var/log/yara-sync.log after 01:00 | Published commit ... files |
| 4 | .yar count on the agent | About 749 |
| 5 | EICAR test on the agent | SUSP_Just_EICAR in yara_scan.log |
| 6 | Repeat the scan | Log line count unchanged |
| 7 | Manager alerts | Rule 100950 for the agent |
| 8 | systemctl list-timers 'yara-scan*' | Daily and weekly times shown |
| 9 | FIM test file in /tmp | Detection within about 30 seconds, no climbing counts |
| 10 | promote.sh | Destination group has agent.conf and yara-rules |

## 13. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Script not found, or folder missing | Folder made in ~/opt instead of /opt | Create it under /opt with sudo |
| Permission denied on /var/ossec/... | Folder is root/wazuh only | Prefix with sudo |
| chmod: Operation not permitted | File made with sudo nano | sudo chown wazuh:wazuh <file> |
| A rule file rejected with a syntax error | YARA older than 4.2 | Install 4.5.2 |
| Rule ID is duplicated in logtest | ID already used | Choose a free ID, for example 100950 to 100999 |
| Logtest passes but no alert | No new detection since the restart, or event not arriving | Re-run the scan and check alerts.json |
| Scan runs for minutes | One YARA process per file, or huge folders | Use the --scan-list wrapper, DAYS and excludes |
| Scan ends in 1 second, log empty | Wrapper truncated by a bad paste | Check wc -l and the last line |
| Cron job fails silently | Missing PATH, or installed on the wrong machine | Add the PATH line, install it on the manager host only |
| Many alerts after the first full scan | State file was empty | Expected once, then quiet |
| Alert on /tmp/yara-4.5.2/tests/... | YARA's own fuzzer test files | Delete the build folder |
| FIM trigger never fires | Active response listens to the wrong rule IDs | Use the IDs that actually fire (see Phase 4) |
| Active-response counts keep climbing | Scan temp files created in a monitored path | Keep working files in /var/ossec/var/ |
| /usr/bin/yara: No such file in active-responses.log | Old yara_linux setup still active | Retire it or leave it, but do not symlink |
| Timer shows NEXT n/a | Previous scan still running | Wait, or sudo systemctl stop yara-scan.service |
| .deb build: tar: Permission denied | Scripts copied with sudo | sudo chown -R $USER yara-pkg before building |

## 14. Known limitations

- The fast wrapper bakes in empty externals, so rules that depend on per-file filename or filepath (for example the Windows Teams rule in thor_inverse_matches.yar) do not match.

- Files over 20 MB are skipped.

- Only Linux endpoints are covered. Windows needs a PowerShell wrapper, the Windows YARA binary and a Windows package.

- The offline package was not tested on a machine with no internet.

- Level 12 alerts send email if mail is configured.

- Promotion is manual by design.

- Rules 100300 and 100301 and the yara_linux active response in our lab belong to an older setup. Agree with its owner what happens to it.

## 15. Day-to-day operation

- Rules: nothing to do. They update at 01:00 on the manager.

- Promote: run promote.sh when yara-test looks clean.

- Add an endpoint: install the .deb, then enroll the agent in the right group.

- Noisy rule: exclude its path in EXCLUDES, or drop the rule file from sync.sh staging, instead of disabling the whole rule set.

- Review: search the dashboard for rule.id:100950.
