from __future__ import annotations

import ipaddress
import math
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.modules.ioc_imports.parser import infer_ioc_type
from app.modules.iocs.validator import IOCValidationError, validate_and_normalize_ioc

CLASSIFIER_VERSION = "m21.1"

_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_DOC_NETS_V4 = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_DOC_NET_V6 = ipaddress.IPv6Network("2001:db8::/32")
_ULA_NET_V6 = ipaddress.IPv6Network("fc00::/7")

_DYNAMIC_DNS_SUFFIXES: tuple[str, ...] = (
    "duckdns.org",
    "ddns.net",
    "no-ip.org",
    "ngrok.io",
    "trycloudflare.com",
)

_FREE_WEBMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "proton.me",
        "protonmail.com",
        "icloud.com",
        "aol.com",
        "yandex.com",
        "mail.com",
        "gmx.com",
        "zoho.com",
    }
)

_EMPTY_FILE_HASHES: frozenset[str] = frozenset(
    {
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
)


@dataclass(frozen=True)
class ClassificationResult:
    raw_value: str
    validation_status: str  # valid | warning | invalid
    detected_ioc_type: str | None = None
    normalized_value: str | None = None
    defanged_value: str | None = None
    ioc_subtype: str | None = None
    network_scope: str = "unknown"
    is_routable: bool | None = None
    warnings: list[dict[str, str]] = field(default_factory=list)
    metadata: dict[str, object] = field(default_factory=dict)
    error_message: str | None = None
    classifier_version: str = CLASSIFIER_VERSION


_HIGH_ABUSE_TLDS: frozenset[str] = frozenset(
    {"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "loan"}
)
_INTERNAL_DOMAIN_SUFFIXES: tuple[str, ...] = (".local", ".internal", ".localhost", ".lan")
_RULE_WEIGHTS: dict[str, int] = {
    "idn_punycode": 25,
    "high_entropy_label": 25,
    "dynamic_dns_suffix": 15,
    "high_abuse_tld": 15,
    "excessive_subdomains": 15,
    "plaintext_http_url": 10,
    "non_standard_port": 15,
    "url_with_ip_host": 20,
    "weak_hash_md5": 10,
    "weak_hash_sha1": 5,
    "empty_file_hash": 5,
    "placeholder_hash": 5,
    "free_webmail_provider": 10,
    "internal_domain_suffix": 0,
    "private_rfc1918": 0,
    "loopback_ip": 0,
    "link_local_ip": 0,
    "reserved_ip": 0,
    "cgnat_ip": 0,
    "documentation_ip": 0,
    "multicast_ip": 0,
}


def _score_and_verdict(
    subtype: str | None,
    scope: str,
    warnings: list[dict[str, str]],
) -> tuple[int, str, list[dict[str, object]]]:
    rule_hits: list[dict[str, object]] = []
    score = 0
    for w in warnings:
        code = w.get("code", "rule")
        weight = _RULE_WEIGHTS.get(code, 5)
        score += weight
        rule_hits.append({"rule_id": code, "reason": w.get("message", ""), "weight": weight})
    if subtype == "url_with_ip_host":
        score += 20
        rule_hits.append(
            {
                "rule_id": "url_with_ip_host",
                "reason": "URL uses a raw IP address literal instead of a domain name.",
                "weight": 20,
            }
        )
    capped = min(100, max(0, score))
    if scope in {"private", "loopback", "link_local", "reserved"}:
        verdict = "benign_internal"
    elif capped >= 45:
        verdict = "high_risk"
    elif capped >= 20:
        verdict = "suspicious"
    else:
        verdict = "informational"
    return capped, verdict, rule_hits


def _warn(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": message}


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def _classify_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[str, str, bool, list[dict[str, str]]]:
    """Return (subtype, network_scope, is_routable, warnings)."""
    warnings: list[dict[str, str]] = []
    if addr.version == 4:
        assert isinstance(addr, ipaddress.IPv4Address)
        if any(addr in net for net in _DOC_NETS_V4):
            warnings.append(_warn("non_routable_ip", "Address is not publicly routable."))
            warnings.append(_warn("documentation_range", "RFC5737 documentation/example IP range."))
            return "documentation_ip", "reserved", False, warnings
        if addr in _CGNAT_NET:
            warnings.append(_warn("non_routable_ip", "Address is not publicly routable."))
            warnings.append(_warn("cgnat_range", "RFC6598 carrier-grade NAT shared address space."))
            return "cgnat", "private", False, warnings
        if addr.is_loopback:
            warnings.append(_warn("non_routable_ip", "Loopback IP address."))
            return "loopback", "loopback", False, warnings
        if addr.is_link_local:
            warnings.append(_warn("non_routable_ip", "Link-local IP address."))
            return "link_local", "link_local", False, warnings
        if addr.is_multicast:
            warnings.append(_warn("non_routable_ip", "Multicast IP address."))
            return "multicast", "reserved", False, warnings
        if addr.is_private:
            warnings.append(_warn("non_routable_ip", "RFC1918 private network address."))
            return "private_rfc1918", "private", False, warnings
        if addr.is_reserved or addr.is_unspecified:
            warnings.append(_warn("non_routable_ip", "Reserved or unspecified IP address."))
            return "reserved_ip", "reserved", False, warnings
        return "public_ipv4", "public", True, warnings

    # IPv6 — check documentation & ULA before generic flags
    assert isinstance(addr, ipaddress.IPv6Address)
    if addr in _DOC_NET_V6:
        warnings.append(_warn("non_routable_ip", "Address is not publicly routable."))
        warnings.append(_warn("documentation_range", "RFC3849 documentation IPv6 prefix."))
        return "documentation_ip", "reserved", False, warnings
    if addr.is_loopback:
        warnings.append(_warn("non_routable_ip", "IPv6 loopback address."))
        return "loopback", "loopback", False, warnings
    if addr.is_link_local:
        warnings.append(_warn("non_routable_ip", "IPv6 link-local address."))
        return "link_local", "link_local", False, warnings
    if addr.is_multicast:
        warnings.append(_warn("non_routable_ip", "IPv6 multicast address."))
        return "multicast", "reserved", False, warnings
    if addr in _ULA_NET_V6:
        warnings.append(_warn("non_routable_ip", "IPv6 unique local address (ULA)."))
        return "ula_ipv6", "private", False, warnings
    if addr.is_reserved or addr.is_unspecified or addr.is_private:
        warnings.append(_warn("non_routable_ip", "Reserved or non-public IPv6 address."))
        return "reserved_ip", "reserved", False, warnings
    return "public_ipv6", "public", True, warnings


def _classify_domain(
    normalized: str,
) -> tuple[str, str, bool | None, list[dict[str, str]], dict[str, object]]:
    labels = normalized.split(".")
    tld = labels[-1]
    left_label = labels[0]
    root_domain = ".".join(labels[-2:]) if len(labels) >= 2 else normalized
    entropy = round(_shannon_entropy(left_label), 3)

    warnings: list[dict[str, str]] = []
    has_punycode = any(lbl.startswith("xn--") for lbl in labels)
    is_dyndns = any(
        normalized == suf or normalized.endswith(f".{suf}") for suf in _DYNAMIC_DNS_SUFFIXES
    )
    high_entropy = len(left_label) >= 12 and entropy >= 3.8

    is_internal = normalized.endswith(_INTERNAL_DOMAIN_SUFFIXES)
    network_scope = "private" if is_internal else "unknown"
    is_routable: bool | None = False if is_internal else None

    if is_internal:
        warnings.append(
            _warn("internal_domain_suffix", "Domain uses internal/non-routable suffix.")
        )
    if has_punycode:
        warnings.append(_warn("idn_punycode", "Contains punycode label (xn--); verify homoglyphs."))
    if is_dyndns:
        warnings.append(
            _warn("dynamic_dns_suffix", "Matches known free dynamic-DNS hosting suffix.")
        )
    if high_entropy:
        warnings.append(
            _warn(
                "high_entropy_label",
                f"Left-most label entropy is {entropy} (length {len(left_label)}).",
            )
        )
    if tld in _HIGH_ABUSE_TLDS:
        warnings.append(
            _warn("high_abuse_tld", f"TLD '.{tld}' appears on the high-abuse TLD list.")
        )
    if len(labels) >= 5:
        warnings.append(
            _warn("excessive_subdomains", f"Domain has {len(labels)} labels (excessive depth).")
        )

    if is_internal:
        subtype = "internal_domain"
    elif has_punycode:
        subtype = "idn_punycode"
    elif is_dyndns:
        subtype = "dynamic_dns"
    elif len(labels) >= 3:
        subtype = "subdomain"
    else:
        subtype = "fqdn"

    metadata: dict[str, object] = {
        "tld": tld,
        "label_count": len(labels),
        "root_domain": root_domain,
        "left_label_entropy": entropy,
        "classifier_version": CLASSIFIER_VERSION,
    }
    return subtype, network_scope, is_routable, warnings, metadata


def _classify_url(
    normalized: str,
) -> tuple[str, str, bool | None, list[dict[str, str]], dict[str, object]]:
    parsed = urlsplit(normalized)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    is_custom_port = port is not None and port != default_port
    path_parts = [p for p in parsed.path.split("/") if p]
    has_query = bool(parsed.query)

    warnings: list[dict[str, str]] = []
    if scheme == "http":
        warnings.append(_warn("plaintext_http_url", "URL uses unencrypted HTTP scheme."))
    if is_custom_port:
        warnings.append(_warn("non_standard_port", f"URL specifies non-standard port {port}."))

    network_scope = "unknown"
    is_routable: bool | None = None
    host_ip_subtype: str | None = None

    try:
        host_ip = ipaddress.ip_address(host)
    except ValueError:
        host_ip = None

    if host_ip is not None:
        host_ip_subtype, network_scope, is_routable, ip_warnings = _classify_ip(host_ip)
        warnings.extend(ip_warnings)
        subtype = "url_with_ip_host"
    elif is_custom_port:
        subtype = "url_with_custom_port"
    else:
        subtype = "https_url" if scheme == "https" else "http_url"

    metadata: dict[str, object] = {
        "scheme": scheme,
        "host": host,
        "port": port,
        "is_custom_port": is_custom_port,
        "path_depth": len(path_parts),
        "has_query": has_query,
        "host_ip_subtype": host_ip_subtype,
        "classifier_version": CLASSIFIER_VERSION,
    }
    return subtype, network_scope, is_routable, warnings, metadata


def _classify_hash(
    ioc_type: str,
    normalized: str,
) -> tuple[str, str, bool | None, list[dict[str, str]], dict[str, object]]:
    warnings: list[dict[str, str]] = []
    subtype = f"{ioc_type}_hash"
    if ioc_type == "md5":
        warnings.append(_warn("weak_hash_md5", "MD5 is collision-prone; prefer SHA-256."))
    elif ioc_type == "sha1":
        warnings.append(_warn("weak_hash_sha1", "SHA-1 is deprecated for collision resistance."))
    if normalized in _EMPTY_FILE_HASHES:
        warnings.append(_warn("empty_file_hash", "Matches well-known empty-file digest."))
    if set(normalized) == {"0"}:
        warnings.append(_warn("placeholder_hash", "All-zero placeholder hash value."))

    metadata: dict[str, object] = {
        "algorithm": ioc_type,
        "hex_length": len(normalized),
        "classifier_version": CLASSIFIER_VERSION,
    }
    return subtype, "not_applicable", None, warnings, metadata


def _classify_email(
    normalized: str,
) -> tuple[str, str, bool | None, list[dict[str, str]], dict[str, object]]:
    domain = normalized.rsplit("@", 1)[1].lower()
    warnings: list[dict[str, str]] = []
    if domain in _FREE_WEBMAIL_DOMAINS:
        subtype = "free_webmail"
        warnings.append(
            _warn("free_webmail_provider", f"Domain '{domain}' is a common free webmail provider.")
        )
    else:
        subtype = "organizational_email"
    metadata: dict[str, object] = {
        "email_domain": domain,
        "classifier_version": CLASSIFIER_VERSION,
    }
    return subtype, "not_applicable", None, warnings, metadata


def classify_ioc(raw_value: str, *, explicit_type: str | None = None) -> ClassificationResult:
    """Pure offline validator + subtype/scope classifier + analyst heuristic warnings."""
    try:
        ioc_type = explicit_type.strip().lower() if explicit_type else infer_ioc_type(raw_value)
        norm = validate_and_normalize_ioc(ioc_type, raw_value)
    except IOCValidationError as exc:
        return ClassificationResult(
            raw_value=raw_value,
            validation_status="invalid",
            detected_ioc_type=explicit_type.strip().lower() if explicit_type else None,
            error_message=str(exc),
        )

    if norm.ioc_type == "url" and "@" in urlsplit(norm.normalized_value).netloc:
        return ClassificationResult(
            raw_value=raw_value,
            validation_status="invalid",
            detected_ioc_type="url",
            normalized_value=norm.normalized_value,
            defanged_value=norm.defanged_value,
            error_message="URL must not embed '@' userinfo credentials.",
        )

    if norm.ioc_type in {"ipv4", "ipv6"}:
        addr = ipaddress.ip_address(norm.normalized_value)
        subtype, scope, routable, warnings = _classify_ip(addr)
        metadata: dict[str, object] = {
            "ip_version": addr.version,
            "classifier_version": CLASSIFIER_VERSION,
        }
    elif norm.ioc_type == "domain":
        subtype, scope, routable, warnings, metadata = _classify_domain(norm.normalized_value)
    elif norm.ioc_type == "url":
        subtype, scope, routable, warnings, metadata = _classify_url(norm.normalized_value)
    elif norm.ioc_type in {"md5", "sha1", "sha256"}:
        subtype, scope, routable, warnings, metadata = _classify_hash(
            norm.ioc_type, norm.normalized_value
        )
    else:
        subtype, scope, routable, warnings, metadata = _classify_email(norm.normalized_value)

    risk_score, verdict, rule_hits = _score_and_verdict(subtype, scope, warnings)
    metadata["risk_score"] = risk_score
    metadata["classification_verdict"] = verdict
    metadata["rule_hits"] = rule_hits
    status = "warning" if warnings else "valid"
    return ClassificationResult(
        raw_value=norm.raw_value,
        validation_status=status,
        detected_ioc_type=norm.ioc_type,
        normalized_value=norm.normalized_value,
        defanged_value=norm.defanged_value,
        ioc_subtype=subtype,
        network_scope=scope,
        is_routable=routable,
        warnings=warnings,
        metadata=metadata,
    )
