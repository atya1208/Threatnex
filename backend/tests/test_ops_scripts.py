from __future__ import annotations

import os
import py_compile
import re
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPTS = (
    _REPO_ROOT / "scripts" / "verify_rls_and_backup.sh",
    _REPO_ROOT / "scripts" / "dev_smoke.sh",
)
_RLS_PROBE_SCRIPT = _REPO_ROOT / "backend" / "scripts" / "verify_rls_m48_p35.py"

_SECRET_PATTERNS = (
    re.compile(r"postgresql(?:\+\w+)?://[^$\s\"']+:[^$\s\"']+@"),
    re.compile(r"(?i)(?:password|passwd|api_key|secret_key)\s*=\s*[\"'][^\"']+[\"']"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
)

_EXPECTED_RLS_TABLES = (
    "intel_requirements",
    "investigation_playbooks",
    "playbook_runs",
    "org_assets",
    "shift_handovers",
    "hunt_queue_items",
    "hunt_internal_searches",
    "hunt_case_decisions",
)


def test_ops_scripts_exist_and_pass_bash_syntax() -> None:
    for script in _SCRIPTS:
        assert script.is_file(), f"Missing script: {script}"
        res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert res.returncode == 0, f"bash -n failed for {script}: {res.stderr}"


def test_ops_scripts_contain_no_hardcoded_credentials() -> None:
    for script in _SCRIPTS:
        text = script.read_text(encoding="utf-8")
        assert "set -euo pipefail" in text
        for pat in _SECRET_PATTERNS:
            assert not pat.search(text), f"Potential hardcoded credential in {script}"


def test_rls_probe_script_syntax_coverage_and_no_secrets() -> None:
    assert _RLS_PROBE_SCRIPT.is_file(), f"Missing RLS probe: {_RLS_PROBE_SCRIPT}"
    py_compile.compile(str(_RLS_PROBE_SCRIPT), doraise=True)

    text = _RLS_PROBE_SCRIPT.read_text(encoding="utf-8")
    for pat in _SECRET_PATTERNS:
        assert not pat.search(text), f"Potential hardcoded credential in {_RLS_PROBE_SCRIPT}"

    assert "NOBYPASSRLS" in text
    assert "relforcerowsecurity" in text
    for table in _EXPECTED_RLS_TABLES:
        assert f'"{table}"' in text, f"Missing table {table} in {_RLS_PROBE_SCRIPT}"


def test_rls_probe_script_requires_dsn() -> None:
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("DATABASE_URL", "THREATNEX_DATABASE_URL")
    }
    res = subprocess.run(
        [sys.executable, str(_RLS_PROBE_SCRIPT)],
        env=clean_env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 2
    assert "Provide --dsn" in res.stderr
