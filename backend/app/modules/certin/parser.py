from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

_ADVISORY_ID_RE = re.compile(r"\b(CIVN|CIAD|CIAR)[-_ ]?(\d{4})[-_ ]?(\d{1,6})\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SEVERITY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("critical", re.compile(r"\bcritical\b", re.IGNORECASE)),
    ("high", re.compile(r"\bhigh(?:\s+severity|\s+risk)?\b", re.IGNORECASE)),
    ("medium", re.compile(r"\bmedium\b|\bmoderate\b", re.IGNORECASE)),
    ("low", re.compile(r"\blow(?:\s+severity|\s+risk)?\b", re.IGNORECASE)),
    ("info", re.compile(r"\binformational\b|\binfo\b", re.IGNORECASE)),
)
_AFFECTED_RE = re.compile(
    r"(?:affect(?:s|ed|ing)?|vulnerabilit(?:y|ies)\s+in|multiple\s+vulnerabilities\s+in)\s+"
    r"([^.;\n]{3,160})",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ParsedCertInAdvisory:
    advisory_id: str
    advisory_type: str
    severity: str
    title: str
    summary: str | None
    affected_software: list[str]
    cve_ids: list[str]


def normalize_advisory_id(raw: str) -> str:
    """Normalize CIVN/CIAD/CIAR identifiers (e.g. 'civn 2026 0001' -> 'CIVN-2026-0001')."""
    match = _ADVISORY_ID_RE.search(raw or "")
    if match:
        prefix, year, seq = match.group(1).upper(), match.group(2), match.group(3)
        return f"{prefix}-{year}-{seq.zfill(4)}"
    return raw.strip().upper()[:64]


def extract_cve_ids(text: str) -> list[str]:
    """Extract deduplicated, sorted, uppercase CVE-YYYY-NNNN+ identifiers."""
    seen: set[str] = set()
    ordered: list[str] = []
    for match in _CVE_RE.findall(text or ""):
        norm = match.upper()
        if norm not in seen:
            seen.add(norm)
            ordered.append(norm)
    return sorted(ordered)


def infer_advisory_type(advisory_id: str, text: str) -> str:
    upper_id = advisory_id.upper()
    if upper_id.startswith("CIVN"):
        return "vulnerability_note"
    if upper_id.startswith("CIAD"):
        return "security_advisory"
    if upper_id.startswith("CIAR"):
        return "alert"
    lowered = text.lower()
    if "guideline" in lowered:
        return "guideline"
    if "alert" in lowered:
        return "alert"
    if "advisory" in lowered:
        return "security_advisory"
    return "vulnerability_note"


def infer_severity(text: str) -> str:
    for level, pattern in _SEVERITY_PATTERNS:
        if pattern.search(text or ""):
            return level
    return "unknown"


def extract_affected_software(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in _AFFECTED_RE.findall(text or ""):
        parts = re.split(r",\s*|\s+and\s+", match)
        for part in parts:
            cleaned = re.sub(r"\s+", " ", part).strip(" :-,.")
            if 2 <= len(cleaned) <= 100 and cleaned.lower() not in seen:
                seen.add(cleaned.lower())
                found.append(cleaned)
                if len(found) >= 15:
                    return found
    return found


def parse_certin_item(
    *,
    title: str,
    summary: str | None,
    canonical_url: str,
    external_id: str | None = None,
) -> ParsedCertInAdvisory:
    """Deterministically parse CERT-In metadata from an ingested intelligence item."""
    combined = " ".join(p for p in (external_id or "", title, summary or "", canonical_url) if p)
    match = _ADVISORY_ID_RE.search(combined)
    if match:
        advisory_id = f"{match.group(1).upper()}-{match.group(2)}-{match.group(3).zfill(4)}"
    else:
        # Stable deterministic fallback ID when an item lacks an explicit CIVN/CIAD code
        digest = hashlib.sha256(f"{canonical_url}\n{title}".encode()).hexdigest()[:10].upper()
        advisory_id = f"CERTIN-{digest}"

    return ParsedCertInAdvisory(
        advisory_id=advisory_id,
        advisory_type=infer_advisory_type(advisory_id, combined),
        severity=infer_severity(combined),
        title=title.strip()[:500],
        summary=summary.strip()[:4000] if summary and summary.strip() else None,
        affected_software=extract_affected_software(f"{title}. {summary or ''}"),
        cve_ids=extract_cve_ids(combined),
    )
