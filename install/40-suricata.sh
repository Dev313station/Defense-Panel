#!/usr/bin/env bash
# Phase 40: Suricata IDS on IFACE (default wlp3s0), ET Open rules, eve.json for the panel
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

backup_etc
ensure_dirs
mkdir -p "$LOG_DIR/suricata"

if ! have suricata; then
  log "installing suricata (Debian package)"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y suricata || fail "suricata package not available"
  manifest_add pkgs "suricata"
else
  ok "suricata already installed"
fi

systemctl disable --now suricata >/dev/null 2>&1 || true

printf 'IFACE=%s\n' "$IFACE" > /etc/defense-panel/suricata.env
chmod 0644 /etc/defense-panel/suricata.env

log "patching /etc/suricata/suricata.yaml (HOME_NET, eve.json -> $LOG_DIR/suricata/eve.json, iface $IFACE)"
python3 "$REPO_DIR/install/patcher.py" suricata /etc/suricata/suricata.yaml "$LOG_DIR/suricata/eve.json" "$IFACE"

mkdir -p /etc/suricata/rules
install -m 0644 "$REPO_DIR/install/files/suricata-local.rules" /etc/suricata/rules/local.rules
manifest_add suricata "/etc/suricata/rules/local.rules"

# The old rev:1 selftest rule matched every DNS query; drop the noise it produced.
if [ -s "$STATE_DIR/panel.db" ]; then
  python3 - "$STATE_DIR/panel.db" <<'PY' || true
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
cur = con.execute(
    "DELETE FROM events WHERE source='suricata' AND rule_id='suricata:9000001'"
    " AND title='DP_SELFTEST DNS query'"
)
con.commit(); con.close()
print(f"  cleaned old DP_SELFTEST rows: {cur.rowcount}")
PY
fi

if have suricata-update; then
  log "updating ET Open rules (suricata-update)"
  if timeout 300 suricata-update >/var/log/defense-panel/suricata/suricata-update.log 2>&1; then
    ok "ET Open rules updated"
  else
    warn "suricata-update failed (see $LOG_DIR/suricata/suricata-update.log); continuing with available rules"
  fi
else
  warn "suricata-update not installed"
fi
if [ ! -s /var/lib/suricata/rules/suricata.rules ]; then
  warn "no /var/lib/suricata/rules/suricata.rules yet; Suricata will run with local.rules only"
  mkdir -p /var/lib/suricata/rules
  : > /var/lib/suricata/rules/suricata.rules
fi

touch "$LOG_DIR/suricata/eve.json"
chmod 0640 "$LOG_DIR/suricata/eve.json" || true

if suricata -T -c /etc/suricata/suricata.yaml >/dev/null 2>&1; then
  ok "suricata config test passed"
else
  warn "suricata -T reported issues; check: suricata -T -c /etc/suricata/suricata.yaml"
fi

install -m 0644 "$REPO_DIR/install/files/suricata.service" /etc/systemd/system/suricata.service
manifest_add suricata "/etc/systemd/system/suricata.service"
systemctl daemon-reload
systemctl enable --now suricata
active="$(wait_active 'suricata' 25 || true)"
[ -n "${active:-}" ] || { journalctl -u suricata -n 30 --no-pager || true; fail "suricata did not become active"; }
ok "suricata active on $IFACE: $active"
log "phase 40 done"
