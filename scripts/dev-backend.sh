#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../backend"
exec uv run uvicorn app.main:create_app --factory \
  --host "${THREATNEX_HOST:-127.0.0.1}" \
  --port "${THREATNEX_PORT:-8000}" \
  --reload \
  --reload-dir app
