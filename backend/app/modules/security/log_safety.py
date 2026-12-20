from __future__ import annotations

import logging
from typing import Any

from app.core.logging import (
    _CREDENTIAL_URI_PATTERN,
    JsonLogFormatter,
    _is_sensitive_key,
    redact_sensitive,
)


def find_unredacted_secret_paths(data: Any, prefix: str = "") -> list[str]:
    """Inspect a log payload and return dotted paths where sensitive values appear unredacted."""
    findings: list[str] = []
    if isinstance(data, dict):
        for raw_key, value in data.items():
            key = str(raw_key)
            path = f"{prefix}.{key}" if prefix else key
            if _is_sensitive_key(key):
                if value is not None and value != "[REDACTED]":
                    findings.append(path)
            else:
                findings.extend(find_unredacted_secret_paths(value, path))
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            findings.extend(find_unredacted_secret_paths(item, f"{prefix}[{idx}]"))
    elif isinstance(data, str):
        for match in _CREDENTIAL_URI_PATTERN.finditer(data):
            if match.group(2) != "[REDACTED]":
                findings.append(f"{prefix}<uri_credentials>" if prefix else "<uri_credentials>")
                break
    return findings


def sanitize_and_verify_log_payload(data: Any) -> dict[str, Any]:
    """Redact a payload using core logging rules and confirm zero unredacted secret paths."""
    redacted = redact_sensitive(data)
    leaks = find_unredacted_secret_paths(redacted)
    if leaks:
        raise ValueError(f"Log payload still contains unredacted secret paths: {leaks}")
    return {"payload": redacted, "verified_safe": True}


def format_safe_log_record(message: str, event_data: dict[str, Any] | None = None) -> str:
    """Format a synthetic log record through JsonLogFormatter and return its JSON string."""
    formatter = JsonLogFormatter()
    record = logging.LogRecord(
        name="threatnex.security",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=message,
        args=(),
        exc_info=None,
    )
    if event_data is not None:
        record.event_data = event_data
    return formatter.format(record)
