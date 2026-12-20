"""M09 — Security Foundation reusable helpers (no M03 auth endpoints or tables)."""

from app.modules.security.crypto import (
    generate_csrf_token,
    generate_session_token,
    hash_password,
    hash_token_sha256,
    needs_rehash,
    verify_csrf_token,
    verify_password,
)
from app.modules.security.headers import SecurityHeadersMiddleware
from app.modules.security.log_safety import (
    find_unredacted_secret_paths,
    format_safe_log_record,
    sanitize_and_verify_log_payload,
)
from app.modules.security.rate_limit import (
    RateLimitResult,
    SlidingWindowRateLimiter,
    make_rate_limit_dependency,
)
from app.modules.security.ssrf import (
    SSRFBlockedError,
    ValidatedOutboundURL,
    is_blocked_ip,
    validate_outbound_url,
    validate_redirect_target,
)

__all__ = [
    "RateLimitResult",
    "SSRFBlockedError",
    "SecurityHeadersMiddleware",
    "SlidingWindowRateLimiter",
    "ValidatedOutboundURL",
    "find_unredacted_secret_paths",
    "format_safe_log_record",
    "generate_csrf_token",
    "generate_session_token",
    "hash_password",
    "hash_token_sha256",
    "is_blocked_ip",
    "make_rate_limit_dependency",
    "needs_rehash",
    "sanitize_and_verify_log_payload",
    "validate_outbound_url",
    "validate_redirect_target",
    "verify_csrf_token",
    "verify_password",
]
