from __future__ import annotations

import re
from dataclasses import dataclass

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_KNOWN_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|"
    r"gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,})\b"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|client[_-]?secret)"
    r"(\s*[:=]\s*)(['\"]?)([^\s'\",;]{4,})\3"
)
_URL_CRED_RE = re.compile(r"(://)([^:\s/@]+):([^@\s/]+)(@)")
_RFC1918_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


@dataclass(frozen=True)
class RedactionResult:
    redacted_text: str
    total_redactions: int
    counts_by_category: dict[str, int]

    def to_summary_dict(self) -> dict[str, object]:
        """Return safe count-only summary (zero raw secret values)."""
        return {
            "total_redactions": self.total_redactions,
            "categories": dict(self.counts_by_category),
        }


def redact_sensitive_text(
    text: str,
    *,
    redact_internal_ips: bool = True,
    redact_emails: bool = True,
) -> RedactionResult:
    """Deterministically strip secrets/credentials/internal markers before egress or logging."""
    counts: dict[str, int] = {}
    out = text

    def _apply(category: str, pattern: re.Pattern[str], replacement: str | object) -> None:
        nonlocal out
        out, n = pattern.subn(replacement, out)  # type: ignore[arg-type]
        if n > 0:
            counts[category] = counts.get(category, 0) + n

    _apply("private_key", _PEM_KEY_RE, "[REDACTED_PRIVATE_KEY]")
    _apply("url_credentials", _URL_CRED_RE, r"\1[REDACTED_CREDENTIALS]\4")
    _apply("bearer_token", _BEARER_RE, "Bearer [REDACTED_TOKEN]")
    _apply("api_key", _KNOWN_KEY_RE, "[REDACTED_API_KEY]")
    _apply("credential_kv", _KV_SECRET_RE, r"\1\2[REDACTED_SECRET]")
    if redact_internal_ips:
        _apply("internal_ip", _RFC1918_RE, "[REDACTED_INTERNAL_IP]")
    if redact_emails:
        _apply("email", _EMAIL_RE, "[REDACTED_EMAIL]")

    total = sum(counts.values())
    return RedactionResult(
        redacted_text=out,
        total_redactions=total,
        counts_by_category=counts,
    )
