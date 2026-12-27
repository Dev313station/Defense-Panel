#!/usr/bin/env bash
# Build a distributable defense-panel tarball + SHA256.
#   bash install/bundle.sh [output-dir]        (default: ./dist)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$HERE/.." && pwd)"
OUT_DIR="${1:-$REPO_DIR/dist}"
mkdir -p "$OUT_DIR"

TAG="$(git -C "$REPO_DIR" describe --tags --abbrev=0 2>/dev/null || true)"
SHA="$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo nogit)"
if [ -n "$TAG" ]; then
  NAME="defense-panel-${TAG}-${SHA}"
else
  NAME="defense-panel-$(date +%Y%m%d)-${SHA}"
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
DEST="$STAGE/$NAME"
mkdir -p "$DEST"

# 1) project files (working tree), minus local/ignored artifacts
tar -C "$REPO_DIR" \
  --exclude=./.git \
  --exclude=./.venv \
  --exclude='*/node_modules' \
  --exclude='*/.venv' \
  --exclude='*/__pycache__' \
  --exclude='*/.pytest_cache' \
  --exclude=./dist \
  --exclude=./frontend/dist \
  --exclude=./frontend/tsconfig.tsbuildinfo \
  --exclude=./install/backup \
  --exclude=./install/manifests \
  --exclude='./install/*.log' \
  --exclude='./install/run*.txt' \
  --exclude='*.dp-orig' \
  --exclude='*.dp-tmp' \
  -cf - . | tar -C "$DEST" -xf -

# 2) built frontend (required by phase 80; saves npm on the target machine)
if [ -f "$REPO_DIR/frontend/dist/index.html" ]; then
  mkdir -p "$DEST/frontend/dist"
  cp -a "$REPO_DIR/frontend/dist/." "$DEST/frontend/dist/"
else
  printf 'WARN: frontend/dist not built; run (cd frontend && npm install && npm run build) before phase 80\n' >&2
fi

# 3) sanity: installer entry points must be present
for f in install/install.sh install/uninstall.sh backend/app/main.py; do
  [ -e "$DEST/$f" ] || { printf 'FAIL: %s missing from bundle\n' "$f" >&2; exit 1; }
done

tar -C "$STAGE" -czf "$OUT_DIR/$NAME.tar.gz" "$NAME"
( cd "$OUT_DIR" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
ls -lh "$OUT_DIR/$NAME.tar.gz" "$OUT_DIR/$NAME.tar.gz.sha256"
