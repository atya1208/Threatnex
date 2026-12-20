from __future__ import annotations

import re

_MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

FORMAT_EXTENSIONS: dict[str, str] = {
    "yara": "yar",
    "sigma": "yml",
    "snort": "rules",
    "suricata": "rules",
    "kql_hunt": "kql",
}


def validate_rule_syntax_static(rule_format: str, rule_content: str) -> list[str]:
    """Pure offline structural sanity checks — never executes any rule."""
    warnings: list[str] = []
    text = rule_content.strip()
    lower = text.lower()
    if rule_format == "yara":
        if "rule " not in lower:
            warnings.append("YARA rule should contain a 'rule <name>' declaration.")
        if "{" not in text or "}" not in text:
            warnings.append("YARA rule should contain balanced '{' and '}' blocks.")
        if "condition:" not in lower:
            warnings.append("YARA rule should include a 'condition:' section.")
    elif rule_format == "sigma":
        if "title:" not in lower:
            warnings.append("Sigma rule should contain a 'title:' field.")
        if "detection:" not in lower:
            warnings.append("Sigma rule should contain a 'detection:' section.")
    elif rule_format in ("snort", "suricata"):
        if not lower.startswith(("alert ", "drop ", "reject ", "pass ", "#")):
            warnings.append(f"{rule_format} rule normally starts with 'alert '.")
        if "(" not in text or ")" not in text:
            warnings.append(f"{rule_format} rule should contain rule options '(...)'.")
    elif rule_format == "kql_hunt":
        if "|" not in text and "where" not in lower:
            warnings.append("KQL hunt query normally includes '|' or 'where' operators.")
    return warnings


def normalize_mitre_ids(raw_ids: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_ids:
        tid = raw.strip().upper()
        if not tid:
            continue
        if not _MITRE_RE.match(tid):
            raise ValueError(
                f"Invalid MITRE ATT&CK technique ID '{raw}' (expected TXXXX or TXXXX.XXX)."
            )
        if tid not in seen:
            seen.add(tid)
            out.append(tid)
    return out
