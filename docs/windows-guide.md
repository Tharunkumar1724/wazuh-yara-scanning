# Wazuh Manager + Windows Endpoint: YARA Scanning Implementation Guide

Step-by-step runbook for a colleague. Everything here was built and tested in our lab with Wazuh 4.14.4 (Docker single-node manager) and a Windows 11 Pro agent (ID 014). Values that are specific to our lab are listed in section 2.

## 1. What this does

The manager downloads public YARA rules (Neo23x0 signature-base) from git, checks that each rule compiles, and publishes the rules into a Wazuh agent group. The Windows agent receives the rules through group sync, so it needs no internet for rules. When a file appears in a watched folder, Wazuh tells the agent to scan it with YARA. Matches are written to a log, the agent forwards the log, and the manager raises an alert (rule 100950, level 12).

```
GitHub (signature-base)
   |  cron on the manager host, nightly
   v
sync.sh: pull -> validate each rule with yarac -> publish to group yara-win-test
   |  Wazuh group sync (no internet needed on the agent)
   v
WINDOWS AGENT: C:\Program Files (x86)\ossec-agent\shared\yara-rules\
   |  new file in a watched folder -> manager rule 100311 -> yara_fim.cmd
   |  also: daily, weekly and boot Scheduled Tasks
   v
yara_scan.ps1 -> yara_scan.log (one JSON line per match, no repeats)
   |  agent forwards the log
   v
MANAGER: rule 100950 -> dashboard alert
```

In our lab a new file produced the manager alert about 2 seconds later.

## 2. Prerequisites and lab values

| Item | Our value | Change it to |
| --- | --- | --- |
| Manager host prompt | wazuh@wazuh | your manager host |
| Manager container | single-node-wazuh.manager-1 | your container name |
| Windows agent ID | 014 | your agent ID |
| Windows group | yara-win-test | any new group name |
| Manager config on the host | /home/wazuh/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf | find yours with docker inspect (step A7) |
| Windows agent folder | C:\Program Files (x86)\ossec-agent | check yours in step B1 |

You need: a working Wazuh manager and dashboard, a Windows agent that shows active, administrator rights on the Windows machine, and internet access on the manager host (to reach GitHub) and on one machine to download the YARA zip.

Two habits that saved us time:

- Check the prompt before pasting. Manager steps run on the manager host, Windows steps in an Administrator PowerShell.

- Paste long scripts as a single block, then check the line count that the guide gives. A cut-off paste produces a script that looks fine but does nothing.

## 3. Part A: Manager host

### A1. Build YARA 4.5.2 on the manager host

Ubuntu 22.04 ships YARA 4.1.3, which cannot compile the newer rules (they use iequals and icontains). The manager host only uses YARA to validate rules.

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
which yarac; yarac --version
```

Expected: /usr/local/bin/yarac and 4.5.2. If which shows /usr/bin, run sudo apt remove -y yara and hash -r. Delete the build folder afterwards: rm -rf /tmp/yara-4.5.2 /tmp/yara.tar.gz.

### A2. Create the Windows group and enroll the agent

```
docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_groups -a -g yara-win-test -q
docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_groups -a -i 014 -g yara-win-test -q
```

Use a separate group for Windows. It has different folders to watch and a different log path than Linux agents.

### A3. Create the sync script

Create it under the real /opt path and edit it without sudo, so your user owns the file.

```
sudo mkdir -p /opt/yara-sync
sudo chown $USER:$USER /opt/yara-sync
nano /opt/yara-sync/sync.sh
```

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
/opt/yara-sync/sync.sh yara-win-test
cat /opt/yara-sync/rejected.log
```

Expected: Published commit ... to yara-win-test: 750 files (the count changes upstream) and an empty rejected.log. The sync takes about a minute, so do not press Ctrl+C.

Note: the script empties yara-rules/ on every run. Anything you add by hand there, including test rules, disappears at the next sync.

### A4. Schedule the sync

Cron needs a PATH that includes /usr/local/bin, otherwise it uses the wrong yarac. The wazuh user must be in the docker group (id wazuh | grep docker).

```
sudo tee /etc/cron.d/yara-sync > /dev/null <<'EOF'
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
10 1 * * * wazuh /opt/yara-sync/sync.sh yara-win-test >> /var/log/yara-sync.log 2>&1
EOF
sudo touch /var/log/yara-sync.log && sudo chown wazuh /var/log/yara-sync.log
```

If you also run Linux agents, add a second line for their group (for example 0 1 * * * wazuh /opt/yara-sync/sync.sh yara-test ...). Check the log the next morning: cat /var/log/yara-sync.log.

### A5. Group configuration for Windows

This file tells the Windows agent which log to forward and which folders to watch in real time.

```
cat > /tmp/agent_win.conf <<'EOF'
<agent_config>
  <localfile>
    <log_format>json</log_format>
    <location>C:\Program Files (x86)\ossec-agent\yara\yara_scan.log</location>
  </localfile>
  <syscheck>
    <directories realtime="yes" check_all="yes">%WINDIR%\Temp</directories>
    <directories realtime="yes" check_all="yes">C:\Users\*\Downloads</directories>
    <directories realtime="yes" check_all="yes">C:\Users\*\AppData\Local\Temp</directories>
  </syscheck>
</agent_config>
EOF
docker cp /tmp/agent_win.conf single-node-wazuh.manager-1:/var/ossec/etc/shared/yara-win-test/agent.conf
docker exec single-node-wazuh.manager-1 chown wazuh:wazuh /var/ossec/etc/shared/yara-win-test/agent.conf
```

sync.sh only clears the yara-rules/ subfolder, so this file survives every sync. The wildcard folders worked in our lab: the agent log showed Monitoring path lines for each expanded user folder.

### A6. Alert rules on the manager

First check that the IDs are free. Both commands must print 0:

```
docker exec single-node-wazuh.manager-1 grep -c 'id="100950"' /var/ossec/etc/rules/local_rules.xml
docker exec single-node-wazuh.manager-1 grep -c 'id="10031[01]"' /var/ossec/etc/rules/local_rules.xml
```

A duplicate rule ID makes Wazuh silently ignore your rule. In our lab 100900 was already used, which is why we use 100950. If yours are taken, pick other free IDs and use them consistently.

Append the rules:

```
docker exec -i single-node-wazuh.manager-1 sh -c 'cat >> /var/ossec/etc/rules/local_rules.xml' <<'EOF'

<group name="yara,">
  <rule id="100950" level="12">
    <decoded_as>json</decoded_as>
    <field name="yara_scan.rule" type="pcre2">.+</field>
    <description>YARA match: $(yara_scan.rule) in $(yara_scan.file)</description>
  </rule>
</group>

<group name="syscheck,yara_win,">
  <rule id="100310" level="7">
    <if_sid>550</if_sid>
    <field name="file" type="pcre2">(?i)^c:\\(windows\\temp|users\\[^\\]+\\(downloads|appdata\\local\\temp))\\</field>
    <description>File modified in a YARA-monitored Windows path</description>
  </rule>
  <rule id="100311" level="7">
    <if_sid>554</if_sid>
    <field name="file" type="pcre2">(?i)^c:\\(windows\\temp|users\\[^\\]+\\(downloads|appdata\\local\\temp))\\</field>
    <description>File added to a YARA-monitored Windows path</description>
  </rule>
</group>
EOF
```

Why separate Windows rules? Wazuh file monitoring raises generic rule 554 for a new file and 550 for a changed file. The manager decides which script to run from the rule ID. Rules 100310 and 100311 match Windows paths only, so a Linux agent never tries to launch a Windows script and the reverse. Windows paths arrive in lowercase, so the pattern is case-insensitive. Stock Wazuh does not have these rules, so if you already have custom rules on the same events (we had 100300 and 100301 for Linux paths), keep them and use your own IDs for Windows.

Test the alert rule before restarting:

```
docker exec -it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
```

Paste this line. Phase 3 must show id: '100950' and no duplicate warning:

```
{"yara_scan":{"rule":"SUSP_Just_EICAR","file":"c:\\windows\\temp\\test.txt"}}
```

### A7. Active response for Windows

Edits made inside the container are lost on restart, so edit the config file that the container mounts. Find it:

```
docker inspect single-node-wazuh.manager-1 --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}'
```

Edit the host file (in our lab /home/wazuh/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf) and add this inside an <ossec_config> block:

```
<command>
  <name>yara_fim_win</name>
  <executable>yara_fim.cmd</executable>
  <timeout_allowed>no</timeout_allowed>
</command>

<active-response>
  <command>yara_fim_win</command>
  <location>local</location>
  <rules_id>100310,100311</rules_id>
</active-response>
```

```
docker restart single-node-wazuh.manager-1
docker exec single-node-wazuh.manager-1 grep -c yara_fim_win /var/ossec/etc/ossec.conf
```

The last command should print 2 or more, which shows the manager loaded the block. Wait about a minute for the agents to reconnect.

## 4. Part B: Windows endpoint

Open PowerShell as Administrator.

### B1. Confirm the agent and that the rules arrived

Wait 2 to 3 minutes after A3 to A5, then:

```
$R = 'C:\Program Files (x86)\ossec-agent'
Test-Path $R
(Get-ChildItem "$R\shared\yara-rules" -Filter *.yar).Count
Get-Content "$R\shared\yara-rules\VERSION"
Select-String -Path "$R\ossec.log" -Pattern 'Monitoring path' | Select-Object -Last 8
```

Expected: True, a count of about 750, a git commit in VERSION (it matches the manager's), and Monitoring path lines for c:\windows\temp and the user folders. If the rule folder is empty, run Restart-Service WazuhSvc and check again. If your agent is installed in C:\Program Files\ossec-agent, every path in this guide changes. We proved that the yara-rules subfolder survives group sync on Windows.

### B2. Get YARA 4.5.2 for Windows

On a machine with internet, download the win64 zip from https://github.com/VirusTotal/yara/releases/tag/v4.5.2. Copy it to the endpoint and extract it into C:\yara-bundle. Check:

```
Get-ChildItem C:\yara-bundle
& C:\yara-bundle\yara64.exe --version
```

Expected: yara64.exe and yarac64.exe are present and the version is 4.5.2. (Our zip held binaries dated 2024, and they reported 4.5.2.) This folder is also your offline installation package.

### B3. Create the scan script

The script compiles the rules once, collects files, scans them in batches, and writes one JSON line per new match. It passes files on the command line, not with --scan-list: the Windows YARA build failed to read paths from a list file in our lab (could not open file with garbled names). It also names its de-duplication set $seenSet, because PowerShell variable names are not case-sensitive and $Seen and $seen are the same variable.

```
$Y = 'C:\yara-bundle'
@'
param(
  [string[]]$Paths,
  [int]$Days = 0
)
$Root     = 'C:\Program Files (x86)\ossec-agent'
$Dir      = "$Root\yara"
$Work     = "$Dir\work"
$Rules    = "$Root\shared\yara-rules"
$Yara     = "$Dir\yara64.exe"
$Yarac    = "$Dir\yarac64.exe"
$Comp     = "$Work\yara-compiled.yarc"
$Log      = "$Dir\yara_scan.log"
$SeenFile = "$Work\yara_seen.txt"
$ErrFile  = "$Work\last_scan_err.txt"
$Ext      = @('-d','filename=','-d','filepath=','-d','extension=','-d','filetype=','-d','owner=')

New-Item -ItemType Directory -Force -Path $Work | Out-Null
(Get-Process -Id $PID).PriorityClass = 'BelowNormal'

function Invoke-YaraBatch([string[]]$Batch) {
  & $Yara -C -f -p 2 $Comp @Batch 2>>$ErrFile | ForEach-Object {
    $i = $_.IndexOf(' ')
    if ($i -lt 1) { return }
    $rule = $_.Substring(0, $i)
    $file = $_.Substring($i + 1)
    $item = Get-Item -LiteralPath $file -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $key = "$rule|$file|$($item.LastWriteTimeUtc.Ticks)"
    if ($script:seenSet.Add($key)) {
      [System.IO.File]::AppendAllText($SeenFile, $key + "`n")
      $jf = $file.Replace('\','\\').Replace('"','\"')
      [System.IO.File]::AppendAllText($Log, '{"yara_scan":{"rule":"' + $rule + '","file":"' + $jf + '"}}' + "`n")
    }
  }
}

$mutex = New-Object System.Threading.Mutex($false, 'Global\YaraScanWazuh')
if (-not $mutex.WaitOne(300000)) { exit 0 }
try {
  if (-not $Paths -or $Paths.Count -eq 0) {
    $Paths = @('C:\Windows\Temp', 'C:\Users', 'C:\ProgramData')
  }

  $ruleFiles = @(Get-ChildItem -Path $Rules -Filter *.yar -File -ErrorAction SilentlyContinue)
  if ($ruleFiles.Count -eq 0) { exit 0 }
  $newest = ($ruleFiles | Measure-Object LastWriteTimeUtc -Maximum).Maximum
  if (-not (Test-Path $Comp) -or (Get-Item $Comp).LastWriteTimeUtc -lt $newest) {
    $inc = "$Work\yara_all.yar"
    $lines = $ruleFiles | ForEach-Object { 'include "' + ($_.FullName -replace '\\','/') + '"' }
    [System.IO.File]::WriteAllLines($inc, [string[]]$lines)
    & $Yarac @Ext $inc $Comp 2>$null
    if ($LASTEXITCODE -ne 0) {
      $good = foreach ($f in $ruleFiles) {
        & $Yarac @Ext $f.FullName "$Work\test.yarc" 2>$null
        if ($LASTEXITCODE -eq 0) { 'include "' + ($f.FullName -replace '\\','/') + '"' }
      }
      [System.IO.File]::WriteAllLines($inc, [string[]]$good)
      & $Yarac @Ext $inc $Comp 2>$null
    }
    Remove-Item "$Work\test.yarc" -ErrorAction SilentlyContinue
  }
  if (-not (Test-Path $Comp)) { exit 1 }

  $skip = '\\(node_modules|\.cache|WinSxS|Packages)\\'
  $cut  = if ($Days -gt 0) { (Get-Date).AddDays(-$Days) } else { [datetime]::MinValue }
  $files = @(foreach ($t in $Paths) {
    if (-not (Test-Path -LiteralPath $t)) { continue }
    if ((Get-Item -LiteralPath $t).PSIsContainer) {
      Get-ChildItem -LiteralPath $t -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -lt 20MB -and $_.LastWriteTime -gt $cut -and $_.FullName -notmatch $skip } |
        ForEach-Object { $_.FullName }
    } else { $t }
  })
  if ($files.Count -eq 0) { exit 0 }

  $seenSet = New-Object 'System.Collections.Generic.HashSet[string]'
  if (Test-Path $SeenFile) { $seenSet.UnionWith([string[]]@(Get-Content $SeenFile)) }
  Remove-Item $ErrFile -ErrorAction SilentlyContinue

  $batch = New-Object 'System.Collections.Generic.List[string]'
  $size = 0
  foreach ($f in $files) {
    if ($batch.Count -gt 0 -and ($batch.Count -ge 200 -or ($size + $f.Length + 3) -gt 28000)) {
      Invoke-YaraBatch $batch.ToArray()
      $batch.Clear(); $size = 0
    }
    $batch.Add($f); $size += $f.Length + 3
  }
  if ($batch.Count -gt 0) { Invoke-YaraBatch $batch.ToArray() }
}
finally { $mutex.ReleaseMutex() }
'@ | Set-Content -Encoding Ascii "$Y\yara_scan.ps1"
(Get-Content "$Y\yara_scan.ps1").Count
```

The last line prints the line count, which should be about 90. A much smaller number means the paste was cut off.

What the script does:

- Recompiles the rules only when a rule file is newer than the compiled file. A recompile of about 750 files takes 1 to 3 minutes, and only the first scan after a rule change pays for it.

- Skips a rule file that does not compile, so one bad file never breaks the scan.

- Scans files up to 20 MB, skips noisy folders, and runs at low priority.

- If -Days is set, only files changed in that many days are scanned (daily mode). Without it, all files are scanned (weekly mode).

- De-duplicates by rule, file and modified time, so a file alerts again only when it changes.

- Uses a lock so two scans never overlap.

- Saves YARA's error output in work\last_scan_err.txt.

### B4. Create the trigger scripts

The manager launches yara_fim.cmd, which starts PowerShell with yara_fim.ps1. That script reads the alert, writes a trace line, and scans the one file.

```
@'
$raw = [Console]::In.ReadLine()
$log = 'C:\Program Files (x86)\ossec-agent\yara\work\fim_trigger.log'
$ts  = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
try { $j = $raw | ConvertFrom-Json } catch { Add-Content $log "$ts badjson"; exit 0 }
$p = $j.parameters.alert.syscheck.path
Add-Content $log "$ts start $p"
if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
  & 'C:\Program Files (x86)\ossec-agent\yara\yara_scan.ps1' -Paths $p
}
Add-Content $log ("{0} done {1}" -f ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0), $p)
exit 0
'@ | Set-Content -Encoding Ascii "$Y\yara_fim.ps1"

@'
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files (x86)\ossec-agent\yara\yara_fim.ps1"
'@ | Set-Content -Encoding Ascii "$Y\yara_fim.cmd"
```

The trace file work\fim_trigger.log shows start and done lines for each scan, which is the quickest way to prove the trigger runs.

### B5. Create the installer

This script copies the files, creates the three Scheduled Tasks, and restarts the agent. It is the only thing you run on each endpoint.

```
@'
param([switch]$AddDefenderExclusion)
$ErrorActionPreference = 'Stop'
$src  = $PSScriptRoot
$root = 'C:\Program Files (x86)\ossec-agent'
if (-not (Test-Path $root)) { throw 'Wazuh agent not found' }
$dir = "$root\yara"
New-Item -ItemType Directory -Force -Path $dir, "$dir\work" | Out-Null
Copy-Item "$src\yara64.exe","$src\yarac64.exe","$src\yara_scan.ps1","$src\yara_fim.ps1" $dir -Force
Copy-Item "$src\yara_fim.cmd" "$root\active-response\bin\" -Force
if ($AddDefenderExclusion) { Add-MpPreference -ExclusionPath "$root\shared","$dir" }

$base = "-NoProfile -ExecutionPolicy Bypass -File `"$dir\yara_scan.ps1`""
$set  = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 4) -MultipleInstances IgnoreNew
$pr   = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "$base -Days 2"
$t = New-ScheduledTaskTrigger -Daily -At 2:00AM -RandomDelay (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName 'YARA-Scan-Daily' -Action $a -Trigger $t -Settings $set -Principal $pr -Force | Out-Null

$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $base
$t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 3:00AM -RandomDelay (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName 'YARA-Scan-Weekly' -Action $a -Trigger $t -Settings $set -Principal $pr -Force | Out-Null

$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "$base -Days 2"
$t = New-ScheduledTaskTrigger -AtStartup
$t.Delay = 'PT10M'
Register-ScheduledTask -TaskName 'YARA-Scan-Boot' -Action $a -Trigger $t -Settings $set -Principal $pr -Force | Out-Null

Restart-Service WazuhSvc
Write-Host 'Installed. Tasks:' ; Get-ScheduledTask -TaskName 'YARA-Scan-*' | Format-Table TaskName, State
'@ | Set-Content -Encoding Ascii "$Y\Install-YaraWazuh.ps1"
```

### B6. Run the installer

```
Set-ExecutionPolicy -Scope Process Bypass -Force
C:\yara-bundle\Install-YaraWazuh.ps1 -AddDefenderExclusion
```

Expected: three tasks (YARA-Scan-Daily, YARA-Scan-Weekly, YARA-Scan-Boot) in state Ready. Check the files:

```
Get-ChildItem 'C:\Program Files (x86)\ossec-agent\yara'
Get-ChildItem 'C:\Program Files (x86)\ossec-agent\active-response\bin\yara_fim.cmd'
```

Defender: the -AddDefenderExclusion switch is for the lab. Defender quarantines malware test strings (including EICAR), and it may flag the rule files because they contain malware signatures. On real clients, get an exclusion for the shared and yara folders approved by the security team.

To install on another endpoint with no internet, copy the whole C:\yara-bundle folder to it and run the same installer command.

## 5. Part C: Tests

Do not use EICAR on Windows, because Defender deletes it before YARA sees it. Use a custom token rule instead.

### C1. Add a test rule on the manager

```
TOK=$(date +%s)
echo $TOK
cat > /tmp/zz_$TOK.yar <<EOF
rule ZZ_Win_$TOK { strings: \$a = "WIN-$TOK" condition: \$a }
EOF
yarac /tmp/zz_$TOK.yar /dev/null && docker cp /tmp/zz_$TOK.yar single-node-wazuh.manager-1:/var/ossec/etc/shared/yara-win-test/yara-rules/
docker exec single-node-wazuh.manager-1 chown wazuh:wazuh /var/ossec/etc/shared/yara-win-test/yara-rules/zz_$TOK.yar
```

Write down the number. Do not run this near the nightly sync time (01:10 UTC), because the sync removes the test rule.

### C2. Manual scan on Windows

Wait 2 minutes. Type the token exactly, with nothing after the last digit. A trailing space in the token cost us a long debugging detour.

```
$TOK = '1794XXXXXX'
$R = 'C:\Program Files (x86)\ossec-agent'
$Y = "$R\yara"
Get-ChildItem "$R\shared\yara-rules" | Where-Object Name -like "zz_$TOK*"
Set-Content "C:\Windows\Temp\manual_$TOK.txt" "WIN-$TOK"
& "$Y\yara_scan.ps1" -Paths "C:\Windows\Temp\manual_$TOK.txt"
Get-Content "$Y\yara_scan.log"
```

The first scan recompiles the rules and can take 1 to 3 minutes. Expected: the rule file is listed and the log has a line like {"yara_scan":{"rule":"ZZ_Win_1794...","file":"C:\\Windows\\Temp\\manual_....txt"}}.

### C3. New-file trigger

Use a monitored folder and an unmonitored control folder:

```
Set-Content "C:\Windows\Temp\fim_$TOK.txt" "WIN-$TOK"
Set-Content "C:\Users\Public\control_$TOK.txt" "WIN-$TOK"
Start-Sleep 30
Get-Content "$Y\yara_scan.log" | Select-String "fim_$TOK|control_$TOK"
Get-Content "$Y\work\fim_trigger.log" -Tail 4
```

Expected: fim_... is detected within seconds, and control_... is not (C:\Users\Public itself is not watched). The trigger log shows start and done lines for the fim_ file.

### C4. Alert on the manager

```
docker exec single-node-wazuh.manager-1 grep "fim_$TOK" /var/ossec/logs/alerts/alerts.json | grep -E '"id":"(100311|100950)"' | cut -c1-300
```

Expected: one alert with rule 100311 (file added) and one with rule 100950 (YARA match), about 2 seconds apart. Read the result like this:

| What you see | Meaning |
| --- | --- |
| Both alerts | The whole chain works |
| 100311 only | The manager saw the file but the script did not detect it. Check fim_trigger.log and last_scan_err.txt |
| 554 only | The path pattern in rule 100311 did not match. Send the raw alert and adjust the regex |
| Nothing | The agent did not report the file. Check the Monitoring path lines and restart the agent |

### C5. Prove a removed rule stops detecting

```
docker exec single-node-wazuh.manager-1 rm -f /var/ossec/etc/shared/yara-win-test/yara-rules/zz_$TOK.yar
```

Wait 2 minutes, then on Windows:

```
Get-ChildItem "$R\shared\yara-rules" | Where-Object Name -like "zz_$TOK*"
Set-Content "C:\Windows\Temp\after_$TOK.txt" "WIN-$TOK"
& "$Y\yara_scan.ps1" -Paths "C:\Windows\Temp\after_$TOK.txt"
Get-Content "$Y\yara_scan.log" | Select-String "after_$TOK"
```

Expected: the rule file is gone and there is no detection for after_. Run the scan by hand, because the automatic scan may still be recompiling after 90 seconds, which would also show no detection for the wrong reason.

### C6. Scheduled tasks

```
Get-ScheduledTask YARA-Scan-* | Select-Object TaskName, State
Start-ScheduledTask YARA-Scan-Daily
Start-Sleep 20
Get-ScheduledTaskInfo YARA-Scan-Daily | Select-Object LastRunTime, LastTaskResult
```

Expected: three tasks in state Ready and LastTaskResult of 0.

### C7. Clean up

```
Remove-Item C:\Windows\Temp\manual_*, C:\Windows\Temp\fim_*, C:\Windows\Temp\after_*, C:\Users\Public\control_* -ErrorAction SilentlyContinue
```

Manager host: rm -f /tmp/zz_*.yar /tmp/agent_win.conf

## 6. Where to find things

| What | Location |
| --- | --- |
| Rules from the manager | C:\Program Files (x86)\ossec-agent\shared\yara-rules\ (about 750 .yar, VERSION, SHA256SUMS) |
| YARA programs and scripts | C:\Program Files (x86)\ossec-agent\yara\ |
| Compiled rules, de-duplication list, error output, trigger trace | ...\yara\work\ |
| Detection log (forwarded to the manager) | ...\yara\yara_scan.log |
| Trigger launcher | ...\ossec-agent\active-response\bin\yara_fim.cmd |
| Scheduled tasks | Task Scheduler, or Get-ScheduledTask YARA-Scan-* |
| Rules on the manager | /var/ossec/etc/shared/yara-win-test/ (agent.conf and yara-rules) |
| Sync log on the manager | /var/log/yara-sync.log |

## 7. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Cannot bind argument to parameter 'Path' because it is an empty string | PowerShell variables are not case-sensitive, so $Seen and $seen collided | Use the script in B3 (it uses $SeenFile and $seenSet) |
| The scan finishes at once and the log file is never created | The scan failed silently, for example the YARA list file could not be read | Use the B3 script, then read work\last_scan_err.txt |
| could not open file with garbled file names | The Windows YARA build cannot read paths from --scan-list | Pass files as arguments, as the B3 script does |
| The test rule is missing on the agent | The nightly sync removed it | Re-add it from the manager, and finish the test before the sync time |
| Search or file names fail in tests | A trailing space in $TOK | Retype the token and check $TOK.Length |
| .yar files or yara64.exe vanish | Defender quarantined them | Check Get-MpThreatDetection, then add the exclusion |
| No manager alert 100310/100311 | Folder settings or path regex not active | Check the Monitoring path lines, restart WazuhSvc, look at one raw syscheck alert |
| Alert 100311 but no 100950 | The trigger script did not detect | Read fim_trigger.log and last_scan_err.txt |
| Duplicate rule ID warning in logtest | The ID is already used | Choose free IDs and update the rules and the active response |
| First scan after a rule change takes minutes | The rules are being recompiled | Wait for it. Later scans take about a second |
| LastTaskResult is not 0 | The task failed to start | Run the script by hand with -Paths and read the error |

## 8. Known limitations

- Rules that depend on per-file filename or filepath do not match, because the scan compiles with empty externals. Most signature-base rules are unaffected. The Windows-targeted rules in thor_inverse_matches.yar (for example the Teams check) are affected.

- The trigger also fires for browser and Windows temp files (*.tmp in AppData\Local\Temp). Each costs about half a second of PowerShell startup. Consider excluding .tmp files in the group's syscheck settings.

- Throughput: the one-process-per-event trigger completes only about one scan per second per agent (we measured this on Linux). Bursts of hundreds of files per second will queue for minutes. We did not stress-test Windows.

- Not tested: the Windows endpoint with no internet, the installer on a clean machine, and Defender behaviour without an exclusion.

- Files over 20 MB are skipped.

- Level 12 alerts send email if mail is configured on the manager.

- Folders outside the watched set are covered only by the daily and weekly scans. A file dropped in C:\Users\Public waits for the next scheduled scan.

## 9. Day-to-day operation

- Rules: nothing to do. They refresh nightly on the manager and reach the agent through the group.

- Add a Windows endpoint: copy C:\yara-bundle to it, run Install-YaraWazuh.ps1, and add the agent to the group with agent_groups -a -i <ID> -g yara-win-test -q.

- Check results: search the dashboard for rule.id:100950.

- Noisy rule: exclude its folder in the script, or drop the rule file in sync.sh, instead of disabling the whole rule set.

- Promote carefully: if you add production groups, copy the tested rule set from the test group instead of pulling from git for each group.
