#!/usr/bin/env bash
# Shared helpers for defense-panel install phases.
set -euo pipefail

REPO_DIR="${REPO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
LOG_DIR="/var/log/defense-panel"
STATE_DIR="/var/lib/defense-panel"
CONF_DIR="/etc/defense-panel"
OPT_DIR="/opt/defense-panel"
BACKUP_DIR="${REPO_DIR}/install/backup"
MANIFEST_DIR="${REPO_DIR}/install/manifests"
SERVICE_USER="${SERVICE_USER:-defense-panel}"
SECLOG_GROUP="seclog"
detect_iface() {
  # Interface of the default IPv4 route (what Suricata should sniff).
  # Explicit IFACE=... always wins; falls back to wlp3s0 when detection fails.
  local dev=""
  if command -v ip >/dev/null 2>&1; then
    dev="$(ip -4 route show default 2>/dev/null | awk '/default/ {for (i = 1; i <= NF; i++) if ($i == "dev") {print $(i + 1); exit}}' || true)"
  fi
  printf '%s' "${dev:-wlp3s0}"
}
IFACE="${IFACE:-$(detect_iface)}"

log()  { printf '\033[1;36m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*"; }
ok()   { printf '\033[1;32m  OK \033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  WARN\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m  FAIL\033[0m %s\n' "$*" >&2; exit 1; }

need_root() {
  [ "$(id -u)" -eq 0 ] || fail "run with sudo: sudo bash $0 $*"
}

have() { command -v "$1" >/dev/null 2>&1; }

apt_install() {
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
}

manifest_add() {
  # manifest_add <phase> <line>
  mkdir -p "$MANIFEST_DIR"
  printf '%s\n' "$2" >> "$MANIFEST_DIR/$1.manifest"
}

backup_etc() {
  # backup_etc <phase>: snapshot /etc before first change
  mkdir -p "$BACKUP_DIR"
  local snap="$BACKUP_DIR/etc-$(date +%Y%m%d-%H%M%S).tar.gz"
  tar -czf "$snap" -C / etc/apt/sources.list.d etc/apt/keyrings etc/defense-panel etc/falco etc/osquery etc/suricata etc/crowdsec etc/opensnitchd 2>/dev/null || true
  log "etc snapshot: $snap"
}

ensure_dirs() {
  getent group "$SECLOG_GROUP" >/dev/null || groupadd --system "$SECLOG_GROUP"
  id "$SERVICE_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
  install -d -m 0750 -g "$SECLOG_GROUP" "$LOG_DIR" "$LOG_DIR"/{falco,suricata,crowdsec,opensnitch,aide,yara}
  install -d -m 0755 "$STATE_DIR" "$OPT_DIR" "$CONF_DIR"
  usermod -aG "$SECLOG_GROUP" "$(id -un 1000 2>/dev/null || echo root)" 2>/dev/null || true
}

add_apt_repo() {
  # add_apt_repo <name> <key_url> <repo_line>
  local name="$1" key_url="$2" repo_line="$3"
  mkdir -p /etc/apt/keyrings
  curl -fsSL "$key_url" | gpg --dearmor --yes -o "/etc/apt/keyrings/${name}.gpg"
  chmod 0644 "/etc/apt/keyrings/${name}.gpg"
  printf '%s\n' "$repo_line" > "/etc/apt/sources.list.d/${name}.list"
  manifest_add "$name" "/etc/apt/sources.list.d/${name}.list"
  manifest_add "$name" "/etc/apt/keyrings/${name}.gpg"
}

normalize_unit_pattern() {
  # systemctl list-units PATTERN needs the .service suffix unless a glob is used
  case "$1" in
    *'*'*|*'?'*|*'['*) printf '%s' "$1" ;;
    *.service|*.timer|*.socket|*.target|*.mount|*.path) printf '%s' "$1" ;;
    *) printf '%s.service' "$1" ;;
  esac
}

apply_crowdsec_whitelist() {
  # apply_crowdsec_whitelist <src> <dst> [unit]
  # Install the whitelist parser and restart crowdsec. CrowdSec refuses to start with an
  # invalid whitelist, so roll the file back on failure (restoring a previously installed
  # whitelist if there was one). Returns 0 only if the new whitelist is in place and the
  # unit is active.
  local src="$1" dst="$2" unit="${3:-crowdsec}" bak=""
  mkdir -p "$(dirname "$dst")"
  if [ -f "$dst" ]; then
    bak="$dst.dp-bak"
    cp -p "$dst" "$bak"
  fi
  install -m 0644 "$src" "$dst"
  if ! systemctl restart "$unit"; then
    warn "$unit failed to restart with whitelist; rolling back"
    if [ -n "$bak" ]; then mv -f "$bak" "$dst"; else rm -f "$dst"; fi
    systemctl restart "$unit" || fail "$unit cannot restart"
    systemctl is-active --quiet "$unit" || fail "$unit not active after whitelist rollback"
    return 1
  fi
  sleep 2
  if ! systemctl is-active --quiet "$unit"; then
    warn "$unit unhealthy with whitelist; rolling back"
    if [ -n "$bak" ]; then mv -f "$bak" "$dst"; else rm -f "$dst"; fi
    systemctl restart "$unit" || fail "$unit cannot restart"
    systemctl is-active --quiet "$unit" || fail "$unit not active after whitelist rollback"
    return 1
  fi
  [ -n "$bak" ] && rm -f "$bak"
  return 0
}

wait_active() {
  # wait_active <unit-name-or-glob> [seconds]
  local pat secs="${2:-20}" i unit
  pat="$(normalize_unit_pattern "$1")"
  for i in $(seq 1 "$secs"); do
    unit="$(systemctl list-units --type=service --state=active --no-legend --no-pager "$pat" 2>/dev/null | awk 'NR==1{print $1}')"
    if [ -n "${unit:-}" ]; then printf '%s' "$unit"; return 0; fi
    sleep 1
  done
  return 1
}
