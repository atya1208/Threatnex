#!/usr/bin/env bash
# THREATNEX v2.0.1 — Read-Only Pilot Smoke Check (Zero Secrets)
# Verifies API health, SPA root, and 401 auth gating on integrations-status.
#
# Usage:
#   BASE_URL=http://127.0.0.1:8000 ./scripts/pilot-smoke-check.sh

set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8000}"
BASE_URL="${BASE_URL%/}"

echo "[smoke] Target: ${BASE_URL}"

health_code="$(curl -sS -o /dev/null -w '%{http_code}' "${BASE_URL}/api/v1/health")"
echo "[smoke] GET /api/v1/health -> HTTP ${health_code}"
[[ "$health_code" == "200" ]] || { echo "[ERROR] Expected 200 from /api/v1/health" >&2; exit 1; }

spa_code="$(curl -sS -o /dev/null -w '%{http_code}' "${BASE_URL}/")"
echo "[smoke] GET / -> HTTP ${spa_code}"
[[ "$spa_code" == "200" ]] || { echo "[ERROR] Expected 200 from /" >&2; exit 1; }

integ_code="$(curl -sS -o /dev/null -w '%{http_code}' "${BASE_URL}/api/v1/enrichment/integrations-status")"
echo "[smoke] GET /api/v1/enrichment/integrations-status (unauth) -> HTTP ${integ_code}"
[[ "$integ_code" == "401" ]] || { echo "[ERROR] Expected 401 unauthenticated from integrations-status" >&2; exit 1; }

echo "[smoke] PASS: health=200, spa=200, integrations-status-unauth=401"
