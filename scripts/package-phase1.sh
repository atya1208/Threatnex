#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$REPO_ROOT/exports"
OUT_ZIP="$OUT_DIR/THREATNEX-Phase1-v1.0.0.zip"
mkdir -p "$OUT_DIR"

echo "==> Checking mandatory genuine lockfiles..."
test -s "$REPO_ROOT/backend/uv.lock" || { echo "ERROR: backend/uv.lock missing or empty!"; exit 1; }
test -s "$REPO_ROOT/frontend/package-lock.json" || { echo "ERROR: frontend/package-lock.json missing or empty!"; exit 1; }

echo "==> Packaging clean archive into $OUT_ZIP..."
rm -f "$OUT_ZIP"
PARENT_DIR="$(dirname "$REPO_ROOT")"
BASE_NAME="$(basename "$REPO_ROOT")"

(
  cd "$PARENT_DIR"
  zip -rq "$OUT_ZIP" "$BASE_NAME"     -x "${BASE_NAME}/.git/*"        "${BASE_NAME}/exports/*"        "${BASE_NAME}/backend/.venv/*"        "${BASE_NAME}/backend/.pytest_cache/*"        "${BASE_NAME}/backend/.ruff_cache/*"        "${BASE_NAME}/backend/.env"        "${BASE_NAME}/backend/.env.*"        "${BASE_NAME}/frontend/node_modules/*"        "${BASE_NAME}/frontend/dist/*"        "${BASE_NAME}/frontend/.vite/*"        "${BASE_NAME}/frontend/.env"        "${BASE_NAME}/frontend/.env.*"        "*/__pycache__/*"        "*.pyc"        "*.log"
)

# Re-add .env.example files explicitly (excluded by .env.* glob above)
(
  cd "$PARENT_DIR"
  zip -q "$OUT_ZIP" "${BASE_NAME}/backend/.env.example" "${BASE_NAME}/frontend/.env.example"
)

echo "==> Verifying ZIP integrity and secret hygiene..."
unzip -tq "$OUT_ZIP"
if unzip -l "$OUT_ZIP" | grep -E '(^|/)(\.env|\.env\.test|\.venv|node_modules|__pycache__)(/|$)' >/dev/null; then
  echo "ERROR: Forbidden secret or cache artifact detected inside ZIP!"
  exit 1
fi

echo "==> Verified lockfiles inside archive:"
unzip -l "$OUT_ZIP" | grep -E '(uv\.lock|package-lock\.json)'
ls -lh "$OUT_ZIP"
echo "==> Clean Phase 1 archive ready: $OUT_ZIP"
