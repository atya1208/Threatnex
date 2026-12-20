from __future__ import annotations

import base64
from datetime import datetime
from typing import Any

import httpx

from app.modules.enrichment.adapter_base import resolve_secret_from_env
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url

TAXII_ACCEPT = "application/taxii+json;version=2.1"
MAX_TAXII_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap


class TaxiiClientError(Exception):
    pass


def validate_taxii_url(raw_url: str, *, resolve_dns: bool = False) -> str:
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned.startswith("https://"):
        raise ValueError("TAXII 2.1 api_root_url must use https:// scheme.")
    try:
        return validate_outbound_url(cleaned, resolve_dns=resolve_dns).url.rstrip("/")
    except SSRFBlockedError as exc:
        raise ValueError(f"TAXII URL blocked by SSRF guard: {exc}") from None


def poll_taxii_collection(
    *,
    api_root_url: str,
    collection_id: str,
    auth_mode: str,
    secret_env_var_name: str | None,
    added_after: datetime | None = None,
    limit: int = 200,
    timeout_seconds: int = 15,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Bounded TAXII 2.1 GET /collections/{id}/objects/ returning STIX-like bundle dict."""
    try:
        safe_root = validate_taxii_url(api_root_url, resolve_dns=(transport is None))
    except ValueError as exc:
        raise TaxiiClientError(str(exc)) from None

    headers: dict[str, str] = {"Accept": TAXII_ACCEPT}
    if auth_mode == "bearer_env":
        secret = resolve_secret_from_env(secret_env_var_name)
        if not secret:
            raise TaxiiClientError("Required bearer secret environment variable is not set.")
        headers["Authorization"] = f"Bearer {secret}"
    elif auth_mode == "basic_env":
        secret = resolve_secret_from_env(secret_env_var_name)
        if not secret:
            raise TaxiiClientError("Required basic secret environment variable is not set.")
        encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {encoded}"

    params: dict[str, str] = {"limit": str(max(1, min(limit, 500)))}
    if added_after is not None:
        params["added_after"] = added_after.isoformat()

    url = f"{safe_root}/collections/{collection_id.strip()}/objects/"
    try:
        with httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
            transport=transport,
        ) as client:
            resp = client.get(url, headers=headers, params=params)
    except httpx.HTTPError as exc:
        raise TaxiiClientError(f"TAXII poll failed: {str(exc)[:180]}") from None

    if resp.status_code != 200:
        raise TaxiiClientError(f"TAXII server returned HTTP {resp.status_code}.")
    if len(resp.content) > MAX_TAXII_BYTES:
        raise TaxiiClientError("TAXII response exceeded 2 MiB safety limit.")

    try:
        payload = resp.json()
    except ValueError as exc:
        raise TaxiiClientError(f"Invalid TAXII JSON response: {exc}") from None

    if not isinstance(payload, dict):
        raise TaxiiClientError("TAXII response must be a JSON object envelope.")
    objs = payload.get("objects")
    if not isinstance(objs, list):
        raise TaxiiClientError("TAXII envelope missing 'objects' list.")

    return {
        "type": "bundle",
        "id": payload.get("id") or f"bundle--taxii-{collection_id}",
        "objects": objs,
    }
