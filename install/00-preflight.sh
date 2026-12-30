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
case "${ID:-}" in
  parrot) res PASS "OS: ${PRETTY_NAME}" ;;
  debian) res PASS "OS: ${PRETTY_NAME} (Debian; installer supports Parrot OS and Debian 13)" ;;
  *) res FAIL "OS: expected Parrot OS or Debian, got ${PRETTY_NAME:-unknown}" ;;
esac

if [ -s /sys/kernel/btf/vmlinux ]; then res PASS "BTF present (Falco modern eBPF viable, kernel $(uname -r))"; else res FAIL "no /sys/kernel/btf/vmlinux"; fi
grep -q bpf /sys/kernel/security/lsm && res PASS "LSM list includes bpf: $(cat /sys/kernel/security/lsm)" || res WARN "LSM list: $(cat /sys/kernel/security/lsm)"

# Commands the install phases need; each missing one is collected so we can print one apt-get line.
MISSING_PKGS=""
need_cmd() {
  # need_cmd <command> <apt-package> [why]
  local cmd="$1" pkg="$2" why="${3:-}"
  if command -v "$cmd" >/dev/null 2>&1; then
    res PASS "cmd $cmd: $($cmd --version 2>/dev/null | head -1)"
  else
    res FAIL "missing command: $cmd${why:+ ($why)}"
    case " $MISSING_PKGS " in *" $pkg "*) ;; *) MISSING_PKGS="$MISSING_PKGS $pkg" ;; esac
  fi
}

need_cmd python3 python3 "runs the API and collector"
need_cmd node nodejs "builds the React UI (phase 80)"
need_cmd npm npm "builds the React UI (phase 80)"
need_cmd git git
need_cmd curl curl "downloads keys and release metadata"
need_cmd gpg gnupg "apt repo keyrings"
need_cmd ip iproute2 "interface detection"
need_cmd ss iproute2 "port check"
need_cmd tar tar
need_cmd awk gawk

if command -v python3 >/dev/null 2>&1 && python3 -c 'import venv, ensurepip' >/dev/null 2>&1; then
  res PASS "python3 venv module available"
else
  res FAIL "missing python3 venv module (phase 70 creates /opt/defense-panel/venv)"
  case " $MISSING_PKGS " in *" python3-venv "*) ;; *) MISSING_PKGS="$MISSING_PKGS python3-venv" ;; esac
fi

if command -v node >/dev/null 2>&1; then
  node_major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
  if [ "${node_major:-0}" -ge 18 ]; then res PASS "node major version ${node_major} (>=18)"
  else res FAIL "node ${node_major} is too old for Vite 6 (need >=18): install nodejs from Debian 13 or NodeSource"; fi
fi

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
if [ -n "$MISSING_PKGS" ]; then
  say "== missing packages:${MISSING_PKGS} =="
  say "Install them first, then re-run the installer:"
  say "  sudo apt-get update && sudo apt-get install -y${MISSING_PKGS}"
fi
say "== result: ${fail_n} FAIL, ${warn_n} WARN =="
[ "$fail_n" -eq 0 ]
