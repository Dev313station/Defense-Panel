#!/usr/bin/env bash
# Phase 0: read-only preflight. Runs as normal user (no sudo needed).
set -uo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT="${REPO_DIR}/install/preflight.log"
PORT="${PORT:-8787}"
detect_iface() {
  local dev=""
  if command -v ip >/dev/null 2>&1; then
    dev="$(ip -4 route show default 2>/dev/null | awk '/default/ {for (i = 1; i <= NF; i++) if ($i == "dev") {print $(i + 1); exit}}' || true)"
  fi
  printf '%s' "${dev:-wlp3s0}"
}
IFACE="${IFACE:-$(detect_iface)}"
fail_n=0
warn_n=0

say() { printf '%s\n' "$*" | tee -a "$REPORT"; }
res() { local s="$1"; shift; printf '[%s] %s\n' "$s" "$*" | tee -a "$REPORT"; case "$s" in FAIL) fail_n=$((fail_n+1));; WARN) warn_n=$((warn_n+1));; esac; }

: > "$REPORT"
say "== defense-panel preflight $(date -Is) =="

. /etc/os-release
case "${ID:-}:${VERSION_CODENAME:-}" in
  parrot:*) res PASS "OS: ${PRETTY_NAME}" ;;
  *) res FAIL "OS: expected Parrot, got ${PRETTY_NAME:-unknown}" ;;
esac

if [ -s /sys/kernel/btf/vmlinux ]; then res PASS "BTF present (Falco modern eBPF viable, kernel $(uname -r))"; else res FAIL "no /sys/kernel/btf/vmlinux"; fi
grep -q bpf /sys/kernel/security/lsm && res PASS "LSM list includes bpf: $(cat /sys/kernel/security/lsm)" || res WARN "LSM list: $(cat /sys/kernel/security/lsm)"

for c in python3 node npm git curl runuser; do
  if command -v "$c" >/dev/null; then res PASS "cmd $c: $($c --version 2>/dev/null | head -1)"; else res FAIL "missing command: $c"; fi
done

avail_kb=$(df -Pk /home | awk 'NR==2{print $4}')
[ "${avail_kb:-0}" -gt 10485760 ] && res PASS "disk /home free: $((avail_kb/1048576)) GiB" || res WARN "disk /home free: $((avail_kb/1048576)) GiB (<10 GiB)"

mem_mb=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
[ "${mem_mb:-0}" -gt 4000 ] && res PASS "RAM: ${mem_mb} MiB" || res WARN "RAM: ${mem_mb} MiB (<4 GiB)"

if ip link show "$IFACE" >/dev/null 2>&1; then res PASS "suricata interface $IFACE exists ($(ip -br -4 addr show "$IFACE" | awk '{print $3}'))"; else res FAIL "interface $IFACE not found (set IFACE=...)"; fi

if ss -ltnH 2>/dev/null | grep -q ":${PORT} "; then res FAIL "port ${PORT} already in use"; else res PASS "port ${PORT} free"; fi

# conflicting/previous installs
for p in falco osquery crowdsec suricata opensnitch aide; do
  if dpkg -s "$p" >/dev/null 2>&1; then res WARN "package already installed: $p (phases are idempotent)"; fi
done

# repo reachability (fast HEAD checks)
for u in https://download.falco.org/packages/deb/ https://pkg.osquery.io/deb/dists/ https://install.crowdsec.net/ https://github.com/VirusTotal/yara-x/releases https://api.github.com/repos/evilsocket/opensnitch/releases/latest; do
  code=$(curl -s -o /dev/null -m 8 -w '%{http_code}' -I "$u" || echo 000)
  case "$code" in 2*|3*) res PASS "reachable $u ($code)";; *) res WARN "unreachable $u ($code)";; esac
done

# cgroup/systemd
if pidof systemd >/dev/null; then res PASS "systemd running"; else res FAIL "systemd not running"; fi
free -m | awk 'NR==2{print "[PASS] state mem used="$3"MiB free="$4"MiB"}' | tee -a "$REPORT"
say "== result: ${fail_n} FAIL, ${warn_n} WARN =="
[ "$fail_n" -eq 0 ]
