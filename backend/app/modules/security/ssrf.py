from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
BLOCKED_HOSTNAMES: frozenset[str] = frozenset({"localhost", "ip6-localhost", "ip6-loopback"})
BLOCKED_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".internal", ".home.arpa")
SPECIAL_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 CGNAT
    ipaddress.ip_network("169.254.0.0/16"),  # IPv4 link-local / cloud metadata
    ipaddress.ip_network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("fc00::/7"),  # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
ResolverFn = Callable[[str, int], Sequence[str]]


class SSRFBlockedError(ValueError):
    """Raised when an outbound URL or redirect target violates SSRF policy."""


@dataclass(frozen=True)
class ValidatedOutboundURL:
    """Validated outbound HTTP(S) URL with pinned, verified public IP addresses."""

    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]


def is_blocked_ip(raw_ip: str | IPAddress) -> bool:
    """Return True if the IP is non-global, private, loopback, metadata, or mapped-internal."""
    addr = ipaddress.ip_address(raw_ip) if isinstance(raw_ip, str) else raw_ip
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return True

    return any(addr in network for network in SPECIAL_BLOCKED_NETWORKS)


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname to unique IP strings via the system resolver."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip_str = str(info[4][0])
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


def validate_outbound_url(
    raw_url: str,
    *,
    resolver: ResolverFn = default_dns_resolver,
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES,
    allow_ports: frozenset[int] | None = None,
    resolve_dns: bool = True,
) -> ValidatedOutboundURL:
    """Validate an outbound URL against SSRF policy including DNS resolution & IP blocklist."""
    if not isinstance(raw_url, str):
        raise SSRFBlockedError("Outbound URL must be a string.")
    cleaned = raw_url.strip()
    if not cleaned:
        raise SSRFBlockedError("Outbound URL must not be empty.")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise SSRFBlockedError("Outbound URL contains invalid whitespace or control characters.")

    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        raise SSRFBlockedError("Outbound URL has an invalid URI or port format.") from None

    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise SSRFBlockedError(f"Outbound URL scheme '{scheme or 'none'}' is not allowed.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SSRFBlockedError("Outbound URL must not embed credentials or userinfo.")

    hostname = (parsed.hostname or "").strip().rstrip(".").lower()
    if not hostname:
        raise SSRFBlockedError("Outbound URL must include a hostname.")
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_SUFFIXES):
        raise SSRFBlockedError("Outbound URL hostname is blocked by SSRF policy.")

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if not (1 <= effective_port <= 65535):
        raise SSRFBlockedError("Outbound URL port is out of range.")
    if allow_ports is not None and effective_port not in allow_ports:
        raise SSRFBlockedError(f"Outbound URL port {effective_port} is not allowed.")

    # Direct IP literal check before DNS lookup
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if is_blocked_ip(literal_ip):
            raise SSRFBlockedError("Outbound IP literal is blocked by SSRF policy.")
        return ValidatedOutboundURL(
            url=cleaned,
            scheme=scheme,
            hostname=hostname,
            port=effective_port,
            resolved_ips=(str(literal_ip),),
        )

    if not resolve_dns:
        return ValidatedOutboundURL(
            url=cleaned,
            scheme=scheme,
            hostname=hostname,
            port=effective_port,
            resolved_ips=(),
        )

    try:
        resolved = list(resolver(hostname, effective_port))
    except OSError:
        raise SSRFBlockedError("Outbound hostname could not be resolved.") from None

    if not resolved:
        raise SSRFBlockedError("Outbound hostname resolved to zero IP addresses.")

    verified_ips: list[str] = []
    for raw_ip in resolved:
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            raise SSRFBlockedError("Outbound hostname resolved to an invalid IP.") from None
        if is_blocked_ip(addr):
            raise SSRFBlockedError("Outbound hostname resolves to a blocked internal IP.")
        verified_ips.append(str(addr))

    return ValidatedOutboundURL(
        url=cleaned,
        scheme=scheme,
        hostname=hostname,
        port=effective_port,
        resolved_ips=tuple(verified_ips),
    )


def validate_redirect_target(
    current_url: str,
    location: str,
    *,
    hop_count: int = 0,
    max_redirects: int = 3,
    resolver: ResolverFn = default_dns_resolver,
    allow_ports: frozenset[int] | None = None,
) -> ValidatedOutboundURL:
    """Resolve and strictly re-validate an HTTP redirect target against SSRF rules."""
    if hop_count >= max_redirects:
        raise SSRFBlockedError(f"Redirect limit exceeded (max {max_redirects} hops).")
    if not isinstance(location, str) or not location.strip():
        raise SSRFBlockedError("Redirect Location header is empty.")

    target_url = urljoin(current_url, location.strip())
    return validate_outbound_url(
        target_url,
        resolver=resolver,
        allow_ports=allow_ports,
    )
