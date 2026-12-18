#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "==> [1/7] Backend lint & format check (ruff)"
(cd "$ROOT_DIR/backend" && uv run ruff check app alembic tests && uv run ruff format --check app alembic tests)

echo "==> [2/7] Backend unit tests (pytest — no PostgreSQL required)"
(cd "$ROOT_DIR/backend" && uv run pytest -v)

echo "==> [3/7] Alembic migration chain inspection (offline check)"
(cd "$ROOT_DIR/backend" && uv run alembic heads && uv run alembic history)

echo "==> [4/7] Frontend typecheck (tsc)"
(cd "$ROOT_DIR/frontend" && npm run typecheck)

echo "==> [5/7] Frontend lint (eslint)"
(cd "$ROOT_DIR/frontend" && npm run lint)

echo "==> [6/7] Frontend tests (vitest)"
(cd "$ROOT_DIR/frontend" && npm run test)

echo "==> [7/7] Frontend production build (vite)"
(cd "$ROOT_DIR/frontend" && npm run build)

echo "==> All M02 automated checks completed."
