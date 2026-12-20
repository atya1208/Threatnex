from __future__ import annotations

from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.modules.security.rate_limit import (
    SlidingWindowRateLimiter,
    default_client_key,
    make_rate_limit_dependency,
    parse_trusted_proxy_networks,
    resolve_client_ip,
)


def _fake_request(
    *,
    peer_host: str | None = "203.0.113.10",
    path: str = "/api/v1/auth/login",
    xff: str | None = None,
    trusted_proxy_cidrs: str = "",
) -> SimpleNamespace:
    headers = {"x-forwarded-for": xff} if xff is not None else {}
    settings = SimpleNamespace(trusted_proxy_cidrs=trusted_proxy_cidrs)
    app = SimpleNamespace(state=SimpleNamespace(settings=settings))
    client = SimpleNamespace(host=peer_host) if peer_host is not None else None
    return SimpleNamespace(
        client=client,
        headers=headers,
        url=SimpleNamespace(path=path),
        scope={"app": app},
        state=SimpleNamespace(),
    )


def test_direct_client_ignores_spoofed_xff_by_default() -> None:
    req = _fake_request(peer_host="198.51.100.5", xff="1.2.3.4")
    assert default_client_key(req) == "198.51.100.5:/api/v1/auth/login"  # type: ignore[arg-type]


def test_trusted_proxy_extracts_real_client_ip_and_blocks_spoofed_prefix() -> None:
    trusted = parse_trusted_proxy_networks("127.0.0.1/32,10.0.0.0/8")
    # Client spoofed 1.2.3.4; reverse proxy appended real client 203.0.113.99
    req = _fake_request(peer_host="127.0.0.1", xff="1.2.3.4, 203.0.113.99")
    assert resolve_client_ip(req, trusted_proxy_networks=trusted) == "203.0.113.99"  # type: ignore[arg-type]


def test_untrusted_proxy_cannot_override_client_ip() -> None:
    trusted = parse_trusted_proxy_networks("10.0.0.0/8")
    req = _fake_request(peer_host="192.0.2.77", xff="198.51.100.1")
    assert resolve_client_ip(req, trusted_proxy_networks=trusted) == "192.0.2.77"  # type: ignore[arg-type]


def test_multi_hop_trusted_proxies_walk_right_to_left() -> None:
    trusted = parse_trusted_proxy_networks("10.0.0.0/8,172.16.0.0/12")
    req = _fake_request(
        peer_host="10.1.2.3",
        xff="6.6.6.6, 203.0.113.42, 172.16.5.4",
    )
    assert resolve_client_ip(req, trusted_proxy_networks=trusted) == "203.0.113.42"  # type: ignore[arg-type]


def test_missing_or_malformed_xff_falls_back_safely_to_peer_ip() -> None:
    trusted = parse_trusted_proxy_networks("127.0.0.1/32")
    req_missing = _fake_request(peer_host="127.0.0.1", xff=None)
    assert resolve_client_ip(req_missing, trusted_proxy_networks=trusted) == "127.0.0.1"  # type: ignore[arg-type]

    req_bad = _fake_request(peer_host="127.0.0.1", xff="not-an-ip-address")
    assert resolve_client_ip(req_bad, trusted_proxy_networks=trusted) == "127.0.0.1"  # type: ignore[arg-type]

    req_none_client = _fake_request(peer_host=None, xff="203.0.113.1")
    assert resolve_client_ip(req_none_client, trusted_proxy_networks=trusted) == "unknown"  # type: ignore[arg-type]


def test_ipv6_trusted_proxy_and_client_address() -> None:
    req = _fake_request(
        peer_host="::1",
        xff="2001:db8::99, fd00::5",
        trusted_proxy_cidrs="::1/128,fd00::/8",
    )
    assert default_client_key(req) == "2001:db8::99:/api/v1/auth/login"  # type: ignore[arg-type]


def test_rate_limiter_enforces_429_per_real_client_behind_trusted_proxy() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60.0)
    dep = make_rate_limit_dependency(limiter)
    r_a1 = _fake_request(
        peer_host="127.0.0.1", xff="203.0.113.1", trusted_proxy_cidrs="127.0.0.1/32"
    )
    r_a2 = _fake_request(
        peer_host="127.0.0.1", xff="203.0.113.1", trusted_proxy_cidrs="127.0.0.1/32"
    )
    r_a3 = _fake_request(
        peer_host="127.0.0.1", xff="203.0.113.1", trusted_proxy_cidrs="127.0.0.1/32"
    )
    r_b1 = _fake_request(
        peer_host="127.0.0.1", xff="203.0.113.2", trusted_proxy_cidrs="127.0.0.1/32"
    )

    assert dep(r_a1) is None  # type: ignore[arg-type]
    assert dep(r_a2) is None  # type: ignore[arg-type]
    blocked = dep(r_a3)  # type: ignore[arg-type]
    assert blocked is not None and blocked.status_code == 429
    # Different real client behind the same proxy is NOT blocked
    assert dep(r_b1) is None  # type: ignore[arg-type]


def test_settings_validates_trusted_proxy_cidrs() -> None:
    s = Settings(trusted_proxy_cidrs="127.0.0.1, 10.0.0.0/8")
    assert s.trusted_proxy_cidrs == "127.0.0.1/32,10.0.0.0/8"

    with pytest.raises(ValidationError):
        Settings(trusted_proxy_cidrs="not-a-cidr")
