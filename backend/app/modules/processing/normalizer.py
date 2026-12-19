from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass

from app.modules.feeds.parsers import strip_html_to_text

PROCESSOR_VERSION = "m16.1"

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"\s+")

_IPV4_RE = re.compile(r"(?<![A-Za-z0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![A-Za-z0-9.])")
_URL_RE = re.compile(r"https?://[^\s<>'\"\]]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_HASH_RE = re.compile(r"\b([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b")
_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9@._-])((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?![A-Za-z0-9._-])"
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

_FALSE_POSITIVE_TLDS: frozenset[str] = frozenset(
    {
        "exe",
        "dll",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "zip",
        "rar",
        "tar",
        "gz",
        "7z",
        "js",
        "ts",
        "py",
        "sh",
        "bat",
        "ps1",
        "vbs",
        "txt",
        "csv",
        "json",
        "xml",
        "yaml",
        "yml",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "webp",
        "log",
        "tmp",
        "bin",
        "dat",
        "cfg",
        "ini",
        "conf",
        "msi",
        "apk",
        "iso",
        "eml",
        "msg",
        "html",
        "htm",
        "css",
        "php",
        "asp",
        "aspx",
        "jsp",
        "sys",
        "bak",
    }
)


@dataclass(frozen=True)
class ProcessedContent:
    processor_version: str
    normalized_title: str
    cleaned_text: str
    word_count: int
    normalized_fingerprint: str
    extracted_iocs: dict[str, list[str]]
    cve_ids: list[str]
    mitre_techniques: list[str]


def _normalize_text(raw: str | None, *, max_length: int = 20000) -> str:
    if not raw:
        return ""
    nfkc = unicodedata.normalize("NFKC", raw)
    no_ctrl = _CONTROL_CHARS_RE.sub(" ", nfkc)
    stripped = strip_html_to_text(no_ctrl, max_length=max_length) or ""
    return _WHITESPACE_RE.sub(" ", stripped).strip()


def _refang_for_extraction(text: str) -> str:
    """Safely refang common CTI notations strictly in memory for indicator extraction."""
    out = re.sub(r"\bhxxps\b", "https", text, flags=re.IGNORECASE)
    out = re.sub(r"\bhxxp\b", "http", out, flags=re.IGNORECASE)
    out = out.replace("[:]", ":").replace("[@]", "@")
    out = out.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    return out


def _dedup_sorted(values: list[str], *, max_items: int = 50) -> list[str]:
    return sorted(set(values))[:max_items]


def _is_valid_ipv4(candidate: str) -> bool:
    parts = candidate.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit():
            return False
        n = int(p)
        if not (0 <= n <= 255):
            return False
    return True


def _extract_iocs(refanged_text: str) -> dict[str, list[str]]:
    ipv4s = [m for m in _IPV4_RE.findall(refanged_text) if _is_valid_ipv4(m)]
    urls = [m.rstrip(".,;:)>\"'") for m in _URL_RE.findall(refanged_text)]
    emails = [m.lower() for m in _EMAIL_RE.findall(refanged_text)]
    hashes = [m.lower() for m in _HASH_RE.findall(refanged_text)]

    domains: list[str] = []
    for raw_dom in _DOMAIN_RE.findall(refanged_text):
        dom = raw_dom.lower().strip(".")
        if not dom or _is_valid_ipv4(dom):
            continue
        tld = dom.rsplit(".", 1)[-1]
        if tld in _FALSE_POSITIVE_TLDS:
            continue
        domains.append(dom)

    return {
        "ipv4": _dedup_sorted(ipv4s),
        "domains": _dedup_sorted(domains),
        "urls": _dedup_sorted(urls),
        "hashes": _dedup_sorted(hashes),
        "emails": _dedup_sorted(emails),
    }


def process_content(title: str, summary: str | None) -> ProcessedContent:
    """Pure deterministic offline normalizer & metadata extractor (zero network/AI calls)."""
    norm_title = _normalize_text(title, max_length=1000)
    cleaned_text = _normalize_text(summary, max_length=20000)
    combined_for_extract = " ".join(p for p in (norm_title, cleaned_text) if p)
    refanged = _refang_for_extraction(combined_for_extract)

    extracted_iocs = _extract_iocs(refanged)
    cve_ids = _dedup_sorted([m.upper() for m in _CVE_RE.findall(combined_for_extract)])
    mitre_techniques = _dedup_sorted([m.upper() for m in _MITRE_RE.findall(combined_for_extract)])

    word_count = len(cleaned_text.split()) if cleaned_text else 0
    fingerprint_src = f"{norm_title.lower()}\n{cleaned_text.lower()}".encode()
    normalized_fingerprint = hashlib.sha256(fingerprint_src).hexdigest()

    return ProcessedContent(
        processor_version=PROCESSOR_VERSION,
        normalized_title=norm_title,
        cleaned_text=cleaned_text,
        word_count=word_count,
        normalized_fingerprint=normalized_fingerprint,
        extracted_iocs=extracted_iocs,
        cve_ids=cve_ids,
        mitre_techniques=mitre_techniques,
    )
