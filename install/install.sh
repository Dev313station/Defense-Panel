#!/usr/bin/env bash
# defense-panel installer entry point.
#   sudo bash install/install.sh --phase 10|20|30|40|50|60|70|80|85|90
#   sudo bash install/install.sh --all [--skip-preflight]
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/lib.sh"

PHASE=""
ALL=0
PREFLIGHT=1
while [ $# -gt 0 ]; do
  case "$1" in
    --phase) PHASE="${2:-}"; shift 2 ;;
    --all) ALL=1; shift ;;
    --skip-preflight) PREFLIGHT=0; shift ;;
    -h|--help)
      sed -n '2,4p' "$0"; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done

need_root "$@"

run_preflight() {
  log "dependency preflight (read-only, no changes to the system)"
  if ! bash "$HERE/00-preflight.sh"; then
    echo
    fail "preflight failed: install the missing packages listed above, then re-run. (or pass --skip-preflight)"
  fi
}

run_phase() {
  local n="$1" file
  file="$(ls "$HERE/${n}-"*.sh 2>/dev/null | head -1 || true)"
  [ -n "$file" ] || fail "no script for phase $n"
  log "========== phase $n: $file =========="
  bash "$file"
}

if [ "$ALL" -eq 1 ]; then
  [ "$PREFLIGHT" -eq 1 ] && run_preflight
  for n in 10 20 30 40 50 60 70 80 85 90; do run_phase "$n"; done
elif [ -n "$PHASE" ]; then
  run_phase "$PHASE"
else
  echo "usage: sudo bash $0 --phase 10|20|30|40|50|60|70|80|85|90   or   sudo bash $0 --all [--skip-preflight]"
  exit 2
fi
