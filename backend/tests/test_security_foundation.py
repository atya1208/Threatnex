from __future__ import annotations

import json

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.modules.security import (
    SlidingWindowRateLimiter,
    SSRFBlockedError,
    find_unredacted_secret_paths,
    format_safe_log_record,
    generate_csrf_token,
    generate_session_token,
    hash_password,
    hash_token_sha256,
    is_blocked_ip,
    make_rate_limit_dependency,
    needs_rehash,
    sanitize_and_verify_log_payload,
    validate_outbound_url,
    validate_redirect_target,
    verify_csrf_token,
    verify_password,
)


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# --- SSRF Guard Tests ---


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",  # CGNAT
        "0.0.0.0",
        "224.0.0.1",  # multicast
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:169.254.169.254",  # IPv4-mapped metadata
    ],
)
def test_ssrf_blocks_non_global_ips(ip: str) -> None:
    assert is_blocked_ip(ip) is True


def test_ssrf_allows_public_ip_and_domain() -> None:
    assert is_blocked_ip("93.184.216.34") is False
    result = validate_outbound_url(
        "https://feeds.example.org/rss.xml",
        resolver=lambda _host, _port: ["93.184.216.34"],
    )
    assert result.scheme == "https"
    assert result.hostname == "feeds.example.org"
    assert result.port == 443
    assert result.resolved_ips == ("93.184.216.34",)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "file:///etc/passwd",
        "ftp://example.org/file",
        "gopher://127.0.0.1:6379/_INFO",
        "https://user:pass@example.org/",
        "http://localhost/health",
        "http://api.internal/secret",
        "http://service.local/",
        "http://127.0.0.1:8000/api/v1/health/live",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8000/",
        "https://example.org/\nbad",
    ],
)
def test_ssrf_rejects_disallowed_urls(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(bad_url, resolver=lambda _h, _p: ["93.184.216.34"])


def test_ssrf_blocks_dns_rebinding_or_internal_resolution() -> None:
    with pytest.raises(SSRFBlockedError, match="blocked internal IP"):
        validate_outbound_url(
            "https://rebind.example.org/feed",
            resolver=lambda _h, _p: ["93.184.216.34", "10.0.0.2"],
        )


def test_ssrf_blocks_redirect_to_internal_ip_and_enforces_hop_limit() -> None:
    with pytest.raises(SSRFBlockedError):
        validate_redirect_target(
            "https://public.example.org/start",
            "http://169.254.169.254/latest/meta-data/",
            resolver=lambda _h, _p: ["93.184.216.34"],
        )

    # Relative redirect to public target succeeds
    ok = validate_redirect_target(
        "https://public.example.org/start",
        "/next/page",
        hop_count=1,
        max_redirects=3,
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    assert ok.url == "https://public.example.org/next/page"

    # Hop limit exceeded
    with pytest.raises(SSRFBlockedError, match="Redirect limit exceeded"):
        validate_redirect_target(
            "https://public.example.org/start",
            "/next",
            hop_count=3,
            max_redirects=3,
            resolver=lambda _h, _p: ["93.184.216.34"],
        )


# --- Security Headers Middleware Tests ---


def test_security_headers_attached_and_hsts_only_in_prod() -> None:
    dev_client = TestClient(create_app(settings=Settings(_env_file=None, env="dev")))
    dev_resp = dev_client.get("/api/v1/health/live")
    assert dev_resp.status_code == 200
    assert dev_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert dev_resp.headers["X-Frame-Options"] == "DENY"
    assert dev_resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "camera=()" in dev_resp.headers["Permissions-Policy"]
    assert dev_resp.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert dev_resp.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert "default-src 'none'" in dev_resp.headers["Content-Security-Policy"]
    assert "Strict-Transport-Security" not in dev_resp.headers

    prod_client = TestClient(create_app(settings=Settings(_env_file=None, env="prod")))
    prod_resp = prod_client.get("/api/v1/health/live")
    assert prod_resp.status_code == 200
    assert "max-age=31536000" in prod_resp.headers["Strict-Transport-Security"]


# --- Rate Limiter Tests ---


def test_sliding_window_rate_limiter_enforces_limit_and_recovers() -> None:
    clock = _FakeClock()
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=10.0, max_keys=2, clock=clock)

    r1 = limiter.check("client-a")
    r2 = limiter.check("client-a")
    r3 = limiter.check("client-a")
    assert r1.allowed is True and r1.remaining == 1
    assert r2.allowed is True and r2.remaining == 0
    assert r3.allowed is False and r3.retry_after_seconds >= 1

    # Advance past window -> permitted again
    clock.advance(10.1)
    r4 = limiter.check("client-a")
    assert r4.allowed is True

    # Bounded key eviction prevents unbounded memory growth
    limiter.check("client-b")
    limiter.check("client-c")
    assert len(limiter._buckets) <= 2


def test_rate_limit_fastapi_hook_returns_429_envelope() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=1, window_seconds=60.0)
    check = make_rate_limit_dependency(limiter)
    app = FastAPI()

    @app.get("/guarded")
    def guarded(request: Request):
        blocked = check(request)
        if blocked is not None:
            return blocked
        return {"ok": True}

    client = TestClient(app)
    first = client.get("/guarded")
    second = client.get("/guarded")
    assert first.status_code == 200
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) >= 1
    assert second.json()["error"]["code"] == "RATE_LIMITED"


# --- CSRF, Session Token & Argon2id Helper Tests ---


def test_argon2id_hash_verify_and_fail_closed() -> None:
    hashed = hash_password("CorrectHorse!BatteryStaple99")
    assert hashed.startswith("$argon2id$")
    assert verify_password("CorrectHorse!BatteryStaple99", hashed) is True
    assert verify_password("WrongPassword!", hashed) is False
    assert verify_password("", hashed) is False
    assert verify_password("anything", "not-a-valid-hash") is False
    assert needs_rehash(hashed) is False
    assert needs_rehash("corrupted-hash") is True


def test_csrf_and_session_token_helpers() -> None:
    t1 = generate_csrf_token()
    t2 = generate_csrf_token()
    assert t1 != t2
    assert len(t1) >= 40
    assert verify_csrf_token(t1, t1) is True
    assert verify_csrf_token(t1, t2) is False
    assert verify_csrf_token(t1, "") is False

    sess = generate_session_token()
    digest = hash_token_sha256(sess)
    assert len(digest) == 64
    assert digest != sess


# --- Secret-Safe Logging Verification Tests ---


def test_secret_safe_logging_helpers_detect_and_prevent_leaks() -> None:
    unsafe_payload = {
        "password": "PlaintextPassword123",
        "nested": {"db_url": "postgresql+psycopg://u:p@host:5432/db"},
        "note": "ok",
    }
    leaks = find_unredacted_secret_paths(unsafe_payload)
    assert "password" in leaks
    assert "nested.db_url" in leaks

    verified = sanitize_and_verify_log_payload(unsafe_payload)
    assert verified["verified_safe"] is True
    assert "PlaintextPassword123" not in json.dumps(verified["payload"])

    formatted = format_safe_log_record(
        "Connecting to postgresql+psycopg://admin:TopSecret@db.local:5432/test",
        {"api_key": "sk-secret-value", "event": "probe"},
    )
    assert "TopSecret" not in formatted
    assert "sk-secret-value" not in formatted
    assert json.loads(formatted)["data"]["api_key"] == "[REDACTED]"
