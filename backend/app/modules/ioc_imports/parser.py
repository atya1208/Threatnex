from __future__ import annotations

import csv
import io
import ipaddress
import re
from dataclasses import dataclass

from app.modules.bookmarks.schemas import normalize_tags
from app.modules.iocs.validator import (
    IOCValidationError,
    refang_value,
    validate_and_normalize_ioc,
)

MAX_BATCH_ROWS = 500
MAX_PAYLOAD_BYTES = 512 * 1024

KNOWN_IOC_TYPES: frozenset[str] = frozenset(
    {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"}
)
VALID_SEVERITIES: frozenset[str] = frozenset(
    {"critical", "high", "medium", "low", "info", "unknown"}
)
VALID_CLASSIFICATIONS: frozenset[str] = frozenset(
    {"tlp_clear", "tlp_green", "tlp_amber", "tlp_amber_strict", "tlp_red", "unclassified"}
)

_HEX_RE = re.compile(r"^[0-9a-f]+$")
_SPLIT_TAGS_RE = re.compile(r"[;|]")


class BatchParseError(ValueError):
    """Raised when a bulk import payload fails structural limits (size, rows, headers)."""


@dataclass(frozen=True)
class ParsedImportRow:
    row_number: int
    raw_value: str
    explicit_ioc_type: str | None = None
    source_name: str | None = None
    source_reference_url: str | None = None
    severity: str | None = None
    confidence: int | None = None
    classification: str | None = None
    tags: tuple[str, ...] = ()
    description: str | None = None
    parse_error: str | None = None


_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def extract_cves(content: str) -> list[str]:
    """Extract unique normalized uppercase CVE identifiers from raw text/CSV input."""
    seen: set[str] = set()
    out: list[str] = []
    for match in _CVE_RE.findall(content or ""):
        cve = match.upper()
        if cve not in seen:
            seen.add(cve)
            out.append(cve)
    return out


def infer_ioc_type(raw_value: str) -> str:
    """Safely infer IOC type after refang (url/email/ipv4/ipv6/hash/domain)."""
    if not isinstance(raw_value, str):
        raise IOCValidationError("IOC value must be a string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_value):
        raise IOCValidationError("IOC value must not contain control characters.")
    trimmed = raw_value.strip()
    if not trimmed:
        raise IOCValidationError("IOC value must not be empty.")
    if any(ch.isspace() for ch in trimmed):
        raise IOCValidationError("IOC value must not contain whitespace.")

    refanged = refang_value(trimmed)
    low = refanged.lower()

    # 1. URL (explicit scheme)
    if low.startswith(("http://", "https://")):
        return "url"

    # 2. Email
    if "@" in refanged:
        return "email"

    # 3. IPv4 / 4. IPv6
    try:
        ip = ipaddress.ip_address(refanged)
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass

    # 5-7. Cryptographic hashes (exact hex lengths)
    if _HEX_RE.match(low):
        if len(low) == 64:
            return "sha256"
        if len(low) == 40:
            return "sha1"
        if len(low) == 32:
            return "md5"

    # 8. Domain fallback (validated strictly by M19 validator)
    return "domain"


def parse_bulk_payload(input_format: str, content: str) -> list[ParsedImportRow]:
    """Parse TXT or CSV content into bounded candidate rows (<= 500 rows, <= 512 KiB)."""
    if len(content.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise BatchParseError(f"Payload exceeds maximum allowed size ({MAX_PAYLOAD_BYTES} bytes).")

    if input_format == "txt":
        rows = _parse_txt(content)
    elif input_format == "csv":
        rows = _parse_csv(content)
    else:
        raise BatchParseError(f"Unsupported input_format: {input_format}")

    if not rows:
        raise BatchParseError("No indicator rows found in payload.")
    if len(rows) > MAX_BATCH_ROWS:
        raise BatchParseError(
            f"Batch contains {len(rows)} rows; maximum allowed per batch is {MAX_BATCH_ROWS}."
        )
    return rows


def _parse_txt(content: str) -> list[ParsedImportRow]:
    rows: list[ParsedImportRow] = []
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        explicit_type: str | None = None
        value = stripped
        if "," in stripped:
            prefix, rest = stripped.split(",", 1)
            norm_prefix = prefix.strip().lower()
            if norm_prefix in KNOWN_IOC_TYPES:
                explicit_type = norm_prefix
                value = rest.strip()
        rows.append(
            ParsedImportRow(
                row_number=line_no,
                raw_value=value[:2048],
                explicit_ioc_type=explicit_type,
            )
        )
    return rows


def _parse_csv(content: str) -> list[ParsedImportRow]:
    reader = csv.DictReader(io.StringIO(content))
    if not reader.fieldnames:
        raise BatchParseError("CSV payload is missing a header row.")
    header_map = {h.strip().lower(): h for h in reader.fieldnames if h}
    if "value" not in header_map:
        raise BatchParseError("CSV header must include a 'value' column.")

    def _cell(row_dict: dict[str, str | None], col: str) -> str:
        orig_key = header_map.get(col)
        if orig_key is None:
            return ""
        return (row_dict.get(orig_key) or "").strip()

    rows: list[ParsedImportRow] = []
    for idx, row_dict in enumerate(reader, start=1):
        raw_val = _cell(row_dict, "value")
        # Preserve completely blank CSV lines only as skip
        if not raw_val and not any((v or "").strip() for v in row_dict.values()):
            continue

        parse_error: str | None = None
        explicit_type = _cell(row_dict, "ioc_type").lower() or None
        if explicit_type and explicit_type not in KNOWN_IOC_TYPES:
            parse_error = f"Unsupported ioc_type '{explicit_type}'."

        sev = _cell(row_dict, "severity").lower() or None
        if sev and sev not in VALID_SEVERITIES and parse_error is None:
            parse_error = f"Invalid severity '{sev}'."

        cls = _cell(row_dict, "classification").lower() or None
        if cls and cls not in VALID_CLASSIFICATIONS and parse_error is None:
            parse_error = f"Invalid classification '{cls}'."

        conf: int | None = None
        conf_str = _cell(row_dict, "confidence")
        if conf_str:
            try:
                conf = int(conf_str)
                if not (0 <= conf <= 100):
                    raise ValueError("out of range")
            except ValueError:
                if parse_error is None:
                    parse_error = f"Invalid confidence '{conf_str}' (must be 0..100)."
                conf = None

        raw_tags_str = _cell(row_dict, "tags")
        tags = tuple(normalize_tags(_SPLIT_TAGS_RE.split(raw_tags_str))) if raw_tags_str else ()

        rows.append(
            ParsedImportRow(
                row_number=idx,
                raw_value=raw_val[:2048],
                explicit_ioc_type=explicit_type if explicit_type in KNOWN_IOC_TYPES else None,
                source_name=_cell(row_dict, "source_name")[:160] or None,
                source_reference_url=_cell(row_dict, "source_reference_url")[:2048] or None,
                severity=sev if sev in VALID_SEVERITIES else None,
                confidence=conf,
                classification=cls if cls in VALID_CLASSIFICATIONS else None,
                tags=tags,
                description=_cell(row_dict, "description")[:4000] or None,
                parse_error=parse_error,
            )
        )
    return rows


def resolve_and_validate_row(row: ParsedImportRow) -> tuple[str, str, str]:
    """Return (ioc_type, normalized_value, defanged_value) or raise IOCValidationError."""
    if row.parse_error:
        raise IOCValidationError(row.parse_error)
    ioc_type = row.explicit_ioc_type or infer_ioc_type(row.raw_value)
    norm = validate_and_normalize_ioc(ioc_type, row.raw_value)
    return norm.ioc_type, norm.normalized_value, norm.defanged_value
