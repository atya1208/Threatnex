from __future__ import annotations

import json
import logging
import re
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

request_id_ctx: ContextVar[str] = ContextVar("request_id", default="-")

SENSITIVE_KEY_MARKERS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "database_url",
    "db_url",
    "dsn",
    "connection_string",
)

# Scrubs any embedded userinfo (username and/or password) inside URI strings such as
# postgresql+psycopg://user:pass@host/db or postgresql+psycopg://user@host/db
_CREDENTIAL_URI_PATTERN = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s/]+)(@)")


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in SENSITIVE_KEY_MARKERS)


def redact_uri_credentials(value: str) -> str:
    """Redact embedded URI credentials (username and password) from log strings."""
    return _CREDENTIAL_URI_PATTERN.sub(r"\1[REDACTED]\3", value)


def redact_sensitive(data: Any) -> Any:
    """Recursively mask values whose keys match sensitive markers or embed URI credentials."""
    if isinstance(data, dict):
        return {
            str(k): ("[REDACTED]" if _is_sensitive_key(str(k)) else redact_sensitive(v))
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [redact_sensitive(item) for item in data]
    if isinstance(data, str):
        return redact_uri_credentials(data)
    return data


class JsonLogFormatter(logging.Formatter):
    """Structured single-line JSON formatter with UTC timestamps and redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_uri_credentials(record.getMessage()),
            "request_id": request_id_ctx.get(),
        }
        event_data = getattr(record, "event_data", None)
        if isinstance(event_data, dict):
            payload["data"] = redact_sensitive(event_data)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Configure application logger once with structured JSON output."""
    logger = logging.getLogger("threatnex")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        logger.addHandler(handler)
    else:
        for handler in logger.handlers:
            handler.setFormatter(JsonLogFormatter())
