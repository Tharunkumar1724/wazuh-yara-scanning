# Wazuh YARA Scanning

YARA malware scanning for Wazuh agents that have no internet access. The manager pulls [signature-base](https://github.com/Neo23x0/signature-base), validates each rule file, and ships rules to agents through group sync. Matches raise rule `100950` (level 12).

```
signature-base -> manager (sync.sh, yarac) -> agent group -> Linux / Windows agent
                                                             scan -> JSON log -> alert
```

Tested in a lab with Wazuh 4.14.4 (Docker single-node), YARA 4.5.2, Ubuntu 22.04 and Windows 11 Pro.

## Layout

| Path | Contents |
| --- | --- |
| `manager/` | Rule sync, promotion, cron and Wazuh config |
| `agents/linux/` | Scan scripts, systemd units, logrotate, .deb build |
| `agents/windows/` | Scan scripts and installer |
| `docs/` | Full [Linux](docs/linux-guide.md) and [Windows](docs/windows-guide.md) guides |

## Quick start

1. **Manager:** follow Phase 1 of the Linux guide or Part A of the Windows guide. Copy `manager/*.sh` to `/opt/yara-sync/` and `manager/cron.d/yara-sync` to `/etc/cron.d/`.
2. **Linux agent:** `agents/linux/build-deb.sh <static-yara-dir>`, then `sudo apt install ./wazuh-yara-scanner_1.0.1_amd64.deb`.
3. **Windows agent:** copy `agents/windows/*` and the YARA 4.5.2 win64 binaries into `C:\yara-bundle`, then run `Install-YaraWazuh.ps1` as Administrator.

## Configuration

`sync.sh` and `promote.sh` read `CONTAINER` from the environment; `sync.sh` also reads `WORK` and `REPO`. Defaults match the lab.

The Linux active response listens to rules `100300,100301`, which are custom lab rules and are not in this repository. On a stock manager, use the rule IDs that actually fire for new files (usually `554` and `550`).

## Known limitations

- Offline installation has not been tested on a fully offline machine.
- Rules that depend on `filename` or `filepath` externals do not match.
- Files over 20 MB are skipped.
- The Linux FIM trigger does not take the lock that the timers use, so two scans can compile rules at once.
- Agents do not verify `SHA256SUMS`.
- `-AddDefenderExclusion` needs security approval outside a lab.
