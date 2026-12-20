from __future__ import annotations

import re
import subprocess
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPTS = (
    _REPO_ROOT / "scripts" / "verify_rls_and_backup.sh",
    _REPO_ROOT / "scripts" / "dev_smoke.sh",
)

_SECRET_PATTERNS = (
    re.compile(r"postgresql(?:\+\w+)?://[^$\s\"']+:[^$\s\"']+@"),
    re.compile(r"(?i)(?:password|passwd|api_key|secret_key)\s*=\s*[\"'][^\"']+[\"']"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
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
