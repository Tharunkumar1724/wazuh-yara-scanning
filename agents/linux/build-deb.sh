#!/bin/bash
# Build the offline .deb. Usage: build-deb.sh <dir with static yara and yarac> [version]
set -euo pipefail
BIN=$(cd "${1:?directory containing static yara and yarac}" && pwd)
VER=${2:-1.0.1}
SRC=$(cd "$(dirname "$0")" && pwd)
PKG=$(mktemp -d)
trap 'rm -rf "$PKG"' EXIT
chmod 755 "$PKG"

install -D -m755 -t "$PKG/usr/local/bin" "$BIN/yara" "$BIN/yarac"
install -D -m755 -t "$PKG/var/ossec/active-response/bin" "$SRC/yara_scan.sh" "$SRC/yara_fim.sh"
install -D -m644 -t "$PKG/etc/systemd/system" "$SRC"/systemd/*
install -D -m644 -t "$PKG/etc/logrotate.d" "$SRC/logrotate/yara-scan"
mkdir -p "$PKG/DEBIAN"

cat > "$PKG/DEBIAN/control" <<EOF
Package: wazuh-yara-scanner
Version: $VER
Architecture: amd64
Maintainer: SOC Team <soc@example.com>
Depends: libssl3, libjansson4, libmagic1
Description: YARA 4.5.2 and scan wrapper for Wazuh agents (offline install)
EOF

cat > "$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
S=/var/ossec/active-response/bin
chmod 750 $S/yara_scan.sh $S/yara_fim.sh
if getent group wazuh >/dev/null; then chown root:wazuh $S/yara_scan.sh $S/yara_fim.sh; fi
systemctl daemon-reload
systemctl enable --now yara-scan.timer yara-scan-full.timer || true
EOF
chmod 755 "$PKG/DEBIAN/postinst"

dpkg-deb --root-owner-group --build "$PKG" "wazuh-yara-scanner_${VER}_amd64.deb"
