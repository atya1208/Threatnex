from __future__ import annotations

import json
import logging

from app.core.logging import JsonLogFormatter, redact_sensitive


def test_redacts_sensitive_fields_and_uri_credentials_recursively() -> None:
    sample = {
        "user": "analyst",
        "api_key": "super-secret-vt-key",
        "database_url": "postgresql+psycopg://appuser:dbpass@127.0.0.1:5432/threatnex",
        "diagnostic": (
            "Failed connecting to postgresql+psycopg://appuser:inlineSecret@127.0.0.1:5432/db"
        ),
        "nested": {
            "Authorization": "Bearer abc123",
            "db_password": "change-me",
            "safe_field": "ok",
        },
        "items": [{"session_token": "xyz"}],
    }

    cleaned = redact_sensitive(sample)

    assert cleaned["user"] == "analyst"
    assert cleaned["api_key"] == "[REDACTED]"
    assert cleaned["database_url"] == "[REDACTED]"
    assert "inlineSecret" not in cleaned["diagnostic"]
    assert "appuser" not in cleaned["diagnostic"]
    assert "postgresql+psycopg://[REDACTED]@127.0.0.1:5432/db" in cleaned["diagnostic"]
    assert cleaned["nested"]["Authorization"] == "[REDACTED]"
    assert cleaned["nested"]["db_password"] == "[REDACTED]"
    assert cleaned["nested"]["safe_field"] == "ok"
    assert cleaned["items"][0]["session_token"] == "[REDACTED]"


def test_json_log_formatter_redacts_message_and_event_data_credentials() -> None:
    formatter = JsonLogFormatter()
    record = logging.LogRecord(
        name="threatnex.database",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="Connection failed for postgresql+psycopg://loguser:logsecret@127.0.0.1:5432/db",
        args=(),
        exc_info=None,
    )
    record.event_data = {
        "database_url": "postgresql+psycopg://loguser:logsecret@127.0.0.1:5432/db",
        "detail": "postgresql+psycopg://loguser:logsecret@127.0.0.1:5432/db",
    }

    formatted = formatter.format(record)
    parsed = json.loads(formatted)

    assert "loguser" not in formatted
    assert "logsecret" not in formatted
    assert parsed["data"]["database_url"] == "[REDACTED]"
    assert parsed["data"]["detail"] == "postgresql+psycopg://[REDACTED]@127.0.0.1:5432/db"
