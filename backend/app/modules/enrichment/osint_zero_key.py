from __future__ import annotations

import ipaddress
import re
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.db.models import User, UserSession
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/enrichment/zero-key-osint", tags=["Zero-Key OSINT Pack"])

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_HASH_RE = re.compile(r"^[a-fA-F0-9]{32,64}$")
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,24}$")


def is_private_or_reserved_ip(raw_ip: str) -> bool:
    """Block RFC1918, loopback, link-local, multicast, and reserved IPs for OPSEC."""
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _check_opsec(indicator: str, tlp: str) -> str | None:
    if tlp.strip().lower() in ("tlp_red", "tlp:red", "red"):
        return "TLP:RED active — external zero-key OSINT lookups are blocked."
    if _IPV4_RE.match(indicator) and is_private_or_reserved_ip(indicator):
        return "Non-routable RFC1918/private/loopback IP blocked by OPSEC guard."
    return None


def lookup_shodan_internetdb(
    ip: str,
    *,
    timeout: float = 6.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    if is_private_or_reserved_ip(ip):
        return {"provider": "shodan_internetdb", "status": "blocked_opsec", "data": {}}
    url = f"https://internetdb.shodan.io/{ip}"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, transport=transport) as client:
            resp = client.get(url)
        if resp.status_code == 404:
            return {"provider": "shodan_internetdb", "status": "no_data", "data": {}}
        if resp.status_code != 200:
            return {
                "provider": "shodan_internetdb",
                "status": "unavailable",
                "http_status": resp.status_code,
                "data": {},
            }
        payload = resp.json()
        return {
            "provider": "shodan_internetdb",
            "status": "ok",
            "data": {
                "ports": list(payload.get("ports") or [])[:50],
                "hostnames": list(payload.get("hostnames") or [])[:25],
                "vulns": list(payload.get("vulns") or [])[:50],
                "tags": list(payload.get("tags") or [])[:25],
            },
        }
    except httpx.HTTPError:
        return {"provider": "shodan_internetdb", "status": "unavailable", "data": {}}


def lookup_greynoise_community(
    ip: str,
    *,
    timeout: float = 6.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    if is_private_or_reserved_ip(ip):
        return {"provider": "greynoise_community", "status": "blocked_opsec", "data": {}}
    url = f"https://api.greynoise.io/v3/community/{ip}"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, transport=transport) as client:
            resp = client.get(url)
        if resp.status_code == 404:
            return {"provider": "greynoise_community", "status": "no_data", "data": {}}
        if resp.status_code != 200:
            return {
                "provider": "greynoise_community",
                "status": "unavailable",
                "http_status": resp.status_code,
                "data": {},
            }
        payload = resp.json()
        return {
            "provider": "greynoise_community",
            "status": "ok",
            "data": {
                "noise": bool(payload.get("noise")),
                "riot": bool(payload.get("riot")),
                "classification": str(payload.get("classification") or "unknown"),
                "name": str(payload.get("name") or ""),
            },
        }
    except httpx.HTTPError:
        return {"provider": "greynoise_community", "status": "unavailable", "data": {}}


def lookup_threatfox(
    indicator: str,
    *,
    timeout: float = 6.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    url = "https://threatfox-api.abuse.ch/api/v1/"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, transport=transport) as client:
            resp = client.post(url, json={"query": "search_ioc", "search_term": indicator})
        if resp.status_code != 200:
            return {
                "provider": "abusech_threatfox",
                "status": "unavailable",
                "http_status": resp.status_code,
                "data": {},
            }
        payload = resp.json()
        items = payload.get("data") if isinstance(payload.get("data"), list) else []
        return {
            "provider": "abusech_threatfox",
            "status": "ok" if items else "no_data",
            "data": {"matches": len(items), "entries": items[:10]},
        }
    except httpx.HTTPError:
        return {"provider": "abusech_threatfox", "status": "unavailable", "data": {}}


def lookup_malwarebazaar(
    hash_value: str,
    *,
    timeout: float = 6.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    url = "https://mb-api.abuse.ch/api/v1/"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, transport=transport) as client:
            resp = client.post(url, data={"query": "get_info", "hash": hash_value})
        if resp.status_code != 200:
            return {
                "provider": "abusech_malwarebazaar",
                "status": "unavailable",
                "http_status": resp.status_code,
                "data": {},
            }
        payload = resp.json()
        items = payload.get("data") if isinstance(payload.get("data"), list) else []
        return {
            "provider": "abusech_malwarebazaar",
            "status": "ok" if items else "no_data",
            "data": {"matches": len(items), "entries": items[:5]},
        }
    except httpx.HTTPError:
        return {"provider": "abusech_malwarebazaar", "status": "unavailable", "data": {}}


def lookup_wayback_cdx(
    domain: str,
    *,
    timeout: float = 6.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    url = f"https://web.archive.org/cdx/search/cdx?url={domain}&output=json&limit=5&fl=timestamp,original,statuscode"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, transport=transport) as client:
            resp = client.get(url)
        if resp.status_code != 200:
            return {
                "provider": "wayback_cdx",
                "status": "unavailable",
                "http_status": resp.status_code,
                "data": {},
            }
        rows = resp.json()
        snapshots = rows[1:] if isinstance(rows, list) and len(rows) > 1 else []
        return {
            "provider": "wayback_cdx",
            "status": "ok" if snapshots else "no_data",
            "data": {"snapshots_found": len(snapshots), "samples": snapshots[:5]},
        }
    except httpx.HTTPError:
        return {"provider": "wayback_cdx", "status": "unavailable", "data": {}}


class ZeroKeyOsintRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    indicator: str = Field(min_length=1, max_length=256)
    tlp: str = Field(default="tlp_green", max_length=32)


@router.post("/lookup")
def zero_key_osint_lookup(
    payload: ZeroKeyOsintRequest,
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    """Run zero-key OSINT adapters with strict TLP:RED & RFC1918 OPSEC guards."""
    indicator = (
        payload.indicator.strip()
        .replace("[.]", ".")
        .replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
    )
    block_reason = _check_opsec(indicator, payload.tlp)
    if block_reason is not None:
        raise HTTPException(status_code=403, detail=block_reason)

    results: list[dict[str, Any]] = []
    if _IPV4_RE.match(indicator):
        results.append(lookup_shodan_internetdb(indicator))
        results.append(lookup_greynoise_community(indicator))
        results.append(lookup_threatfox(indicator))
    elif _HASH_RE.match(indicator):
        results.append(lookup_malwarebazaar(indicator))
        results.append(lookup_threatfox(indicator))
    elif _DOMAIN_RE.match(indicator):
        results.append(lookup_wayback_cdx(indicator))
        results.append(lookup_threatfox(indicator))
        results.append(
            {
                "provider": "email_auth_dns",
                "status": "ok",
                "data": {
                    "domain": indicator,
                    "spf_record_hint": f"dig +short TXT {indicator} | grep v=spf1",
                    "dmarc_record_hint": f"dig +short TXT _dmarc.{indicator}",
                },
            }
        )
    else:
        results.append(lookup_threatfox(indicator))

    return {"indicator": indicator, "tlp": payload.tlp, "results": results}
