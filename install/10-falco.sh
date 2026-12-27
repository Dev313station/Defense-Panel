#!/usr/bin/env bash
# Phase 10: Falco (modern eBPF) with JSON file output for the panel
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

backup_etc
ensure_dirs
mkdir -p "$LOG_DIR/falco"

if ! have falco; then
  log "adding Falco apt repo"
  add_apt_repo falco "https://falco.org/repo/falcosecurity-packages.asc" \
    "deb [signed-by=/etc/apt/keyrings/falco.gpg] https://download.falco.org/packages/deb stable main"
  apt-get update -qq
  log "installing falco (modern_ebpf)"
  FALCO_FRONTEND=noninteractive FALCOCTL_ENABLED=no FALCO_DRIVER_CHOICE=modern_ebpf \
    DEBIAN_FRONTEND=noninteractive apt-get install -y falco

  mkdir -p /etc/falco/rules.d
  install -m 0644 "$REPO_DIR/install/files/falco-selftest.yaml" /etc/falco/rules.d/99-defense-panel-selftest.yaml
  manifest_add falco "/etc/falco/rules.d/99-defense-panel-selftest.yaml"
  manifest_add pkgs "falco"
else
  ok "falco already installed"
fi

install -m 0644 "$REPO_DIR/install/files/falco-selftest.yaml" /etc/falco/rules.d/99-defense-panel-selftest.yaml 2>/dev/null || true

log "patching /etc/falco/falco.yaml (json_output + file_output + modern_ebpf)"
python3 "$REPO_DIR/install/patcher.py" falco /etc/falco/falco.yaml "$LOG_DIR/falco/falco.json"

touch "$LOG_DIR/falco/falco.json"
chmod 0640 "$LOG_DIR/falco/falco.json" || true

unit=""
for u in falco-modern-bpf.service falco-bpf.service falco.service; do
  if systemctl list-unit-files --no-legend "$u" 2>/dev/null | grep -q "$u"; then unit="$u"; break; fi
done
if [ -z "$unit" ]; then
  unit="$(systemctl list-unit-files --no-legend 'falco*' | awk 'NR==1{print $1}')"
fi
[ -n "$unit" ] || fail "no falco systemd unit found"
log "enabling $unit"
systemctl enable "$unit"
systemctl restart "$unit"
active="$(wait_active 'falco*' 25 || true)"
[ -n "${active:-}" ] || { journalctl -u "$unit" -n 30 --no-pager || true; fail "falco did not become active"; }
ok "falco active: $active"

manifest_add falco "/etc/falco/falco.yaml"
manifest_add falco "/etc/falco/falco.yaml.dp-orig"
manifest_add falco "$LOG_DIR/falco/falco.json"
log "phase 10 done: falco -> $LOG_DIR/falco/falco.json"
