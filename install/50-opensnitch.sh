#!/usr/bin/env bash
# Phase 50: OpenSnitch daemon (outgoing connection monitoring, no GUI)
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

backup_etc
ensure_dirs

DEB_URL="https://github.com/evilsocket/opensnitch/releases/download/v1.8.0/opensnitch_1.8.0-1_amd64.deb"
DEB_PATH="/tmp/opensnitch_1.8.0-1_amd64.deb"

if ! dpkg -s opensnitch >/dev/null 2>&1; then
  log "downloading opensnitch v1.8.0 deb"
  curl -fsSL "$DEB_URL" -o "$DEB_PATH" || fail "download failed: $DEB_URL"
  log "installing opensnitch daemon"
  DEBIAN_FRONTEND=noninteractive apt-get install -y nftables >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y "$DEB_PATH" || fail "opensnitch deb install failed"
  rm -f "$DEB_PATH"
  manifest_add pkgs "opensnitch"
else
  ok "opensnitch already installed"
fi

CFG=/etc/opensnitchd/default-config.json
if [ ! -f "$CFG" ]; then
  warn "$CFG missing; writing minimal config"
  mkdir -p /etc/opensnitchd/rules
  cat > "$CFG" <<'EOF'
{"Server":{"Address":"unix:///tmp/osui.sock","Authentication":{"Type":"simple"}},"DefaultAction":"allow","DefaultDuration":"once","InterceptUnknown":false,"ProcMonitorMethod":"ebpf","LogLevel":2,"LogUTC":true,"LogMicro":false,"Firewall":"nftables","Rules":{"Path":"/etc/opensnitchd/rules/","EnableChecksums":false}}
EOF
fi

log "patching $CFG (allow default, intercept unknown, log -> $LOG_DIR/opensnitch/opensnitchd.log)"
python3 "$REPO_DIR/install/patcher.py" opensnitch "$CFG" "$LOG_DIR/opensnitch/opensnitchd.log"
manifest_add opensnitch "$CFG"
manifest_add opensnitch "$CFG.dp-orig"

touch "$LOG_DIR/opensnitch/opensnitchd.log"
chmod 0640 "$LOG_DIR/opensnitch/opensnitchd.log" || true

ounit=""
for u in opensnitch.service opensnitchd.service; do
  if systemctl list-unit-files --no-legend "$u" 2>/dev/null | grep -q "$u"; then ounit="$u"; break; fi
done
[ -n "$ounit" ] || fail "opensnitch systemd unit not found"
systemctl enable --now "$ounit"
active="$(wait_active "$ounit" 20 || true)"
[ -n "${active:-}" ] || { journalctl -u "$ounit" -n 30 --no-pager || true; fail "opensnitch did not become active"; }
ok "opensnitch active: $active"
log "phase 50 done"
