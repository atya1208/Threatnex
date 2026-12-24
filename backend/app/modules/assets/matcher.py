from __future__ import annotations

import ipaddress
from dataclasses import dataclass


@dataclass(frozen=True)
class WatchlistEntry:
    asset_id: str
    asset_code: str
    asset_type: str
    value: str
    normalized_value: str
    criticality: str
    owner_team: str | None = None


def normalize_asset_value(asset_type: str, raw_value: str) -> str:
    """Normalize asset values for deterministic storage and matching."""
    cleaned = raw_value.strip()
    if asset_type in ("domain", "email_domain"):
        cleaned = cleaned.lower().lstrip("*.").rstrip(".")
        if "@" in cleaned:
            cleaned = cleaned.rsplit("@", 1)[-1]
        return cleaned
    if asset_type == "ip":
        return str(ipaddress.ip_address(cleaned))
    if asset_type == "cidr":
        return str(ipaddress.ip_network(cleaned, strict=False))
    if asset_type == "asn":
        upper = cleaned.upper()
        if upper.startswith("AS"):
            upper = upper[2:]
        if not upper.isdigit():
            raise ValueError("ASN must be numeric (e.g., AS13335 or 13335).")
        return f"AS{int(upper)}"
    return cleaned.lower()


def _refang(candidate: str) -> str:
    return (
        candidate.strip()
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .lower()
    )


def _match_single(candidate_raw: str, entry: WatchlistEntry) -> str | None:
    cand = _refang(candidate_raw)
    if not cand:
        return None

    target = entry.normalized_value

    if entry.asset_type in ("domain", "email_domain"):
        host = cand
        if "://" in host:
            host = host.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        if "@" in host:
            host = host.rsplit("@", 1)[-1]
        host = host.rstrip(".")
        if host == target:
            return "exact_domain"
        if host.endswith("." + target):
            return "subdomain_match"
        return None

    if entry.asset_type == "ip":
        try:
            if str(ipaddress.ip_address(cand)) == target:
                return "exact_ip"
        except ValueError:
            return None
        return None

    if entry.asset_type == "cidr":
        try:
            net = ipaddress.ip_network(target, strict=False)
            if "/" in cand:
                cand_net = ipaddress.ip_network(cand, strict=False)
                if cand_net.subnet_of(net):  # type: ignore[arg-type]
                    return "subnet_in_cidr"
            else:
                addr = ipaddress.ip_address(cand)
                if addr in net:
                    return "ip_in_cidr"
        except (ValueError, TypeError):
            return None
        return None

    if entry.asset_type == "asn":
        norm_cand = cand.upper()
        if norm_cand.isdigit():
            norm_cand = f"AS{int(norm_cand)}"
        return "exact_asn" if norm_cand == target else None

    if entry.asset_type in ("product_cpe", "brand"):
        if target and target in cand:
            return f"{entry.asset_type}_substring"
        return None

    return None


def match_candidates_against_watchlist(
    candidates: list[str],
    watchlist: list[WatchlistEntry],
) -> list[dict[str, object]]:
    """Match incoming IOCs/advisory terms against org watchlist completely offline."""
    hits: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()
    for raw in candidates:
        for entry in watchlist:
            reason = _match_single(raw, entry)
            if reason is None:
                continue
            key = (raw, entry.asset_id)
            if key in seen:
                continue
            seen.add(key)
            hits.append(
                {
                    "candidate": raw,
                    "asset_id": entry.asset_id,
                    "asset_code": entry.asset_code,
                    "asset_type": entry.asset_type,
                    "asset_value": entry.value,
                    "criticality": entry.criticality,
                    "owner_team": entry.owner_team,
                    "match_reason": reason,
                }
            )
    return hits
