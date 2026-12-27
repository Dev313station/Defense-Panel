#!/usr/bin/env bash
# Local smoke test for the built UI + API (no root, temp state).
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="${TMPDIR:-/tmp}/dp-smoke"
rm -rf "$TMP"
mkdir -p "$TMP/logs/falco" "$TMP/logs/suricata" "$TMP/logs/opensnitch" "$TMP/logs/aide" "$TMP/state" "$TMP/conf"
printf 'dp-smoke-token-%s\n' "$RANDOM" > "$TMP/conf/token"
export DP_LOG_DIR="$TMP/logs" DP_STATE_DIR="$TMP/state" DP_CONF_DIR="$TMP/conf" DP_TOKEN_FILE="$TMP/conf/token" DP_PORT=8799
cd "$ROOT/backend"
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8799 --log-level warning &
PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  sleep 0.6
  curl -fsS http://127.0.0.1:8799/api/health >/dev/null 2>&1 && break
done
TOK="$(cat "$TMP/conf/token")"
echo "--- health"
curl -sS http://127.0.0.1:8799/api/health; echo
echo "--- spa index status"
curl -sS -o /dev/null -w '%{http_code} %{content_type}\n' http://127.0.0.1:8799/
echo "--- asset status"
ASSET="$(ls "$ROOT/frontend/dist/assets" | grep -m1 '\.js$')"
curl -sS -o /dev/null -w '%{http_code} %{content_type}\n' "http://127.0.0.1:8799/assets/$ASSET"
echo "--- spa route /events"
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8799/events
echo "--- api no token"
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8799/api/overview
echo "--- api with token (keys)"
curl -sS -H "Authorization: Bearer $TOK" http://127.0.0.1:8799/api/overview | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sorted(d.keys()))'
echo "--- sources"
curl -sS -H "Authorization: Bearer $TOK" http://127.0.0.1:8799/api/sources | python3 -c 'import json,sys; d=json.load(sys.stdin); print([s["name"] for s in d["sources"]])'
echo "--- guides"
curl -sS -H "Authorization: Bearer $TOK" http://127.0.0.1:8799/api/guides | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["guides"]), [g["slug"] for g in d["guides"]])'
echo "--- posture"
curl -sS -H "Authorization: Bearer $TOK" http://127.0.0.1:8799/api/posture | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("score"), d.get("summary"), len(d.get("checks",[])))'
echo "--- scan bad path"
curl -sS -X POST -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d '{"path":"/proc/self"}' http://127.0.0.1:8799/api/scan; echo
kill "$PID" 2>/dev/null
wait "$PID" 2>/dev/null
echo "--- done"
