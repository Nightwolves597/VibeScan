#!/usr/bin/env bash
# Build the Flutter web bundle offline-ready and mirror it into backend/static/web
# (committed; served by FastAPI). Contributor-only: end users never run Flutter.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FRONTEND="$ROOT/frontend"
DEST="$ROOT/backend/static/web"

if ! command -v flutter >/dev/null 2>&1; then
  echo "ERROR: flutter not found on PATH (need Flutter 3.47.x)." >&2
  exit 2
fi

cd "$FRONTEND"
ver=$(flutter --version 2>&1)
printf '%s\n' "${ver%%$'\n'*}"
flutter pub get
flutter build web --release --csp --no-web-resources-cdn
python3 -I "$ROOT/scripts/sort_wasm_hashes.py" "$FRONTEND/build/web"

mkdir -p "$DEST"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete "$FRONTEND/build/web/" "$DEST/"
else
  rm -rf "$DEST"
  mkdir -p "$DEST"
  cp -R "$FRONTEND/build/web/." "$DEST/"
fi

python3 -I "$ROOT/scripts/check_build_stamp.py" --repo "$ROOT" --write
echo "Bundle copied to backend/static/web. Commit it together with .build-stamp."
