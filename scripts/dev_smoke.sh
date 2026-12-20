#!/usr/bin/env bash
# THREATNEX OPS-01 — Fast Local QA & Security Smoke Summary
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "=== [1/3] Backend Ruff & Unit Tests ==="
(
  cd "$ROOT_DIR/backend"
  uv run --locked ruff check app alembic tests
  uv run --locked ruff format --check app alembic tests
  uv run --locked pytest -q -m "not postgres_integration"
)

echo "=== [2/3] Frontend Typecheck, Lint, Test & Build ==="
(
  cd "$ROOT_DIR/frontend"
  npm run typecheck
  npm run lint
  npm run test
  npm run build
)

echo "=== [3/3] Frontend Production Dependency Audit ==="
(
  cd "$ROOT_DIR/frontend"
  npm audit --omit=dev
)

echo "=== DEV_SMOKE_PASS ==="
