from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_HEX_RE = re.compile(r"^[0-9a-f]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^[a-z]{2,24}$")
_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}$")

_FALSE_POSITIVE_TLDS: frozenset[str] = frozenset(
    {
        "exe",
        "dll",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "zip",
        "rar",
        "tar",
        "gz",
        "7z",
        "js",
        "ts",
        "py",
        "sh",
        "bat",
        "ps1",
        "vbs",
        "txt",
        "csv",
        "json",
        "xml",
        "yaml",
        "yml",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "webp",
        "log",
        "tmp",
        "bin",
        "dat",
        "cfg",
        "ini",
        "conf",
        "msi",
        "apk",
        "iso",
        "eml",
        "msg",
        "html",
        "htm",
        "css",
        "php",
        "asp",
        "aspx",
        "jsp",
        "sys",
        "bak",
    }
)


class IOCValidationError(ValueError):
    """Raised when an IOC value fails strict offline validation."""


@dataclass(frozen=True)
class NormalizedIOC:
    ioc_type: str
    raw_value: str
    normalized_value: str
    defanged_value: str


def refang_value(raw: str) -> str:
    """Safely refang common CTI notations strictly in memory."""
    out = re.sub(r"^hxxps(?=[:\[])", "https", raw, flags=re.IGNORECASE)
    out = re.sub(r"^hxxp(?=[:\[])", "http", out, flags=re.IGNORECASE)
    out = out.replace("[:]", ":").replace("[@]", "@")
    out = out.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    return out


def defang_value(ioc_type: str, normalized: str) -> str:
    """Convert a normalized IOC into a safe non-clickable defanged representation."""
    if ioc_type in {"md5", "sha1", "sha256"}:
        return normalized
    if ioc_type == "url":
        out = re.sub(r"^https://", "hxxps://", normalized, flags=re.IGNORECASE)
        out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
        return out.replace(".", "[.]").replace("@", "[@]")
    if ioc_type == "email":
        return normalized.replace("@", "[@]").replace(".", "[.]")
    if ioc_type == "ipv6":
        return normalized.replace(":", "[:]")
    return normalized.replace(".", "[.]")


def _validate_domain(candidate: str) -> str:
    dom = candidate.strip().rstrip(".").lower()
    if not dom or len(dom) > 253 or "." not in dom:
        raise IOCValidationError("Domain must be a valid fully qualified hostname.")
    labels = dom.split(".")
    if len(labels) < 2:
        raise IOCValidationError("Domain must include at least two labels.")
    tld = labels[-1]
    if not _TLD_RE.match(tld) or tld in _FALSE_POSITIVE_TLDS:
        raise IOCValidationError(f"Domain TLD '.{tld}' is invalid or resembles a file extension.")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise IOCValidationError("Domain contains invalid hostname characters or length.")
    return dom


def validate_and_normalize_ioc(ioc_type: str, raw_value: str) -> NormalizedIOC:
    """Pure offline validator, normalizer, and defanger for the 8 supported IOC types."""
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

    if ioc_type == "ipv4":
        try:
            addr = ipaddress.IPv4Address(refanged)
        except ValueError:
            raise IOCValidationError("Invalid IPv4 address syntax.") from None
        norm = str(addr)
    elif ioc_type == "ipv6":
        try:
            addr6 = ipaddress.IPv6Address(refanged)
        except ValueError:
            raise IOCValidationError("Invalid IPv6 address syntax.") from None
        norm = addr6.compressed.lower()
    elif ioc_type == "domain":
        try:
            ipaddress.ip_address(refanged)
        except ValueError:
            pass
        else:
            raise IOCValidationError("IP literal provided for domain type; select ipv4 or ipv6.")
        norm = _validate_domain(refanged)
    elif ioc_type == "url":
        parsed = urlsplit(refanged)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or not parsed.hostname:
            raise IOCValidationError("URL must use http:// or https:// with a valid host.")
        try:
            port = parsed.port
        except ValueError:
            raise IOCValidationError("URL contains an invalid port.") from None
        host = parsed.hostname.lower().rstrip(".")
        # Re-check host is either a valid IP or valid domain-like label
        try:
            ip_host = ipaddress.ip_address(host)
            host_str = f"[{ip_host.compressed}]" if ip_host.version == 6 else str(ip_host)
        except ValueError:
            host_str = _validate_domain(host)
        netloc = f"{host_str}:{port}" if port is not None else host_str
        if parsed.username is not None or parsed.password is not None:
            userinfo = parsed.username or ""
            if parsed.password is not None:
                userinfo = f"{userinfo}:{parsed.password}"
            netloc = f"{userinfo}@{netloc}"
        path = parsed.path or ""
        query = f"?{parsed.query}" if parsed.query else ""
        fragment = f"#{parsed.fragment}" if parsed.fragment else ""
        norm = f"{scheme}://{netloc}{path}{query}{fragment}"
    elif ioc_type in {"md5", "sha1", "sha256"}:
        expected_len = {"md5": 32, "sha1": 40, "sha256": 64}[ioc_type]
        low = refanged.lower()
        if len(low) != expected_len or not _HEX_RE.match(low):
            raise IOCValidationError(
                f"{ioc_type.upper()} hash must be exactly {expected_len} hexadecimal characters."
            )
        norm = low
    elif ioc_type == "email":
        low = refanged.lower()
        if not _EMAIL_RE.match(low):
            raise IOCValidationError("Invalid email address syntax.")
        domain_part = low.rsplit("@", 1)[1]
        _validate_domain(domain_part)
        norm = low
    else:
        raise IOCValidationError(f"Unsupported IOC type: {ioc_type}")

    return NormalizedIOC(
        ioc_type=ioc_type,
        raw_value=trimmed,
        normalized_value=norm,
        defanged_value=defang_value(ioc_type, norm),
    )


def neutralize_csv_cell(value: str | int | None) -> str:
    """Prevent spreadsheet formula injection on CSV exports."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in {"=", "+", "-", "@", "\t", "\r"}:
        return f"'{text}"
    return text
