from __future__ import annotations

import re
from dataclasses import dataclass

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_THREAT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ransomware",
        re.compile(r"\bransomware\b|\blockbit\b|\bblackcat\b|\bextortion\b", re.IGNORECASE),
    ),
    (
        "supply_chain",
        re.compile(
            r"\bsupply[- ]chain\b|\btyposquat\w*\b|\bmalicious package\b|\bcompromised repo\b",
            re.IGNORECASE,
        ),
    ),
    (
        "apt",
        re.compile(
            r"\bapt\d*\b|\bnation[- ]state\b|\bespionage\b|\bstate[- ]sponsored\b",
            re.IGNORECASE,
        ),
    ),
    (
        "phishing",
        re.compile(
            r"\bphishing\b|\bspear[- ]phish\w*\b|\bcredential harvest\w*\b|\bbec\b",
            re.IGNORECASE,
        ),
    ),
    (
        "vulnerability",
        re.compile(
            r"\bcve-\d{4}-\d+\b|\bzero[- ]day\b|\b0-day\b|\brce\b|\bremote code execution\b"
            r"|\bvulnerabilit(?:y|ies)\b|\bexploit(?:ed|ation)?\b|\bpatch\b",
            re.IGNORECASE,
        ),
    ),
    (
        "malware",
        re.compile(
            r"\bmalware\b|\btrojan\b|\bbotnet\b|\binfostealer\b|\bstealer\b|\bbackdoor\b|\brat\b",
            re.IGNORECASE,
        ),
    ),
    (
        "advisory",
        re.compile(r"\badvisory\b|\balert\b|\bwarning\b|\bkev\b", re.IGNORECASE),
    ),
)

_SEVERITY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "critical",
        re.compile(
            r"\bcritical\b|\bzero[- ]day\b|\b0-day\b|\bactively exploited\b"
            r"|\bcvss\s*(?:9\.\d|10(?:\.0)?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "high",
        re.compile(
            r"\bhigh(?:[- ]severity|[- ]risk)?\b|\brce\b|\bremote code execution\b"
            r"|\bcvss\s*[78]\.\d\b",
            re.IGNORECASE,
        ),
    ),
    (
        "medium",
        re.compile(r"\bmedium\b|\bmoderate\b|\bcvss\s*[456]\.\d\b", re.IGNORECASE),
    ),
    (
        "low",
        re.compile(r"\blow(?:[- ]severity|[- ]risk)?\b|\bcvss\s*[0-3]\.\d\b", re.IGNORECASE),
    ),
    (
        "info",
        re.compile(r"\binformational\b|\bresearch report\b|\btrend report\b", re.IGNORECASE),
    ),
)


@dataclass(frozen=True)
class ClassifiedGlobalItem:
    threat_type: str
    severity_hint: str
    cve_ids: list[str]


def extract_cves(text: str) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for match in _CVE_RE.findall(text or ""):
        norm = match.upper()
        if norm not in seen:
            seen.add(norm)
            ordered.append(norm)
    return sorted(ordered)


def classify_intel_item(
    *,
    title: str,
    summary: str | None = None,
    raw_categories: list[str] | None = None,
) -> ClassifiedGlobalItem:
    """Pure deterministic offline classifier; never fabricates dates or certainty."""
    cats = " ".join(str(c) for c in (raw_categories or []) if c)
    combined = " ".join(p for p in (title, summary or "", cats) if p)

    cve_ids = extract_cves(combined)

    threat_type = "general"
    for label, pattern in _THREAT_RULES:
        if pattern.search(combined):
            threat_type = label
            break

    severity_hint = "unknown"
    for level, pattern in _SEVERITY_RULES:
        if pattern.search(combined):
            severity_hint = level
            break

    return ClassifiedGlobalItem(
        threat_type=threat_type,
        severity_hint=severity_hint,
        cve_ids=cve_ids,
    )
