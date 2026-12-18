#!/usr/bin/env bash
set -euo pipefail

if command -v service >/dev/null 2>&1; then
  sudo service postgresql start >/dev/null 2>&1 || true
fi
