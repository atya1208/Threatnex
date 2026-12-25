from __future__ import annotations

import json
from uuid import uuid4

import httpx
import pytest

from app.modules.enrichment.osint_search import (
    clear_osint_cache,
    list_osint_engine_statuses,
    run_unified_osint_search,
)


def _mock_transport(handler):  # type: ignore[no-untyped-def]
    return httpx.MockTransport(handler)


def test_osint_opsec_blocks_private_ip_and_tlp_red(monkeypatch: pytest.MonkeyPatch) -> None:
    clear_osint_cache()
    monkeypatch.setenv("VT_API_KEY", "SUPER_SECRET_VT_KEY")
    called = False

    def fail_if_called(_req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    priv = run_unified_osint_search(
        org_id=uuid4(),
        indicator="10.0.0.5",
        providers=["virustotal", "abuseipdb"],
        transport=_mock_transport(fail_if_called),
    )
    assert priv["opsec_blocked"] is True
    assert all(r["status"] == "blocked_opsec" for r in priv["results"])  # type: ignore[union-attr]
    assert called is False

    red = run_unified_osint_search(
        org_id=uuid4(),
        indicator="8.8.8.8",
        providers=["virustotal"],
        tlp="tlp_red",
        transport=_mock_transport(fail_if_called),
    )
    assert red["opsec_blocked"] is True
    assert "SUPER_SECRET_VT_KEY" not in json.dumps(red)
    assert called is False


def test_osint_missing_key_falls_back_to_pivot_url_without_secret_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_osint_cache()
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    statuses = list_osint_engine_statuses()
    vt_meta = next(e for e in statuses if e["id"] == "virustotal")
    assert vt_meta["configured"] is False

    out = run_unified_osint_search(
        org_id=uuid4(),
        indicator="8.8.8.8",
        providers=["virustotal", "abuseipdb"],
        transport=_mock_transport(lambda _r: httpx.Response(500)),
    )
    results = out["results"]  # type: ignore[assignment]
    assert all(r["configured"] is False and r["status"] == "not_configured" for r in results)
    assert all(str(r["pivot_url"]).startswith("https://") for r in results)


def test_osint_fanout_partial_failure_isolation_and_ttl_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_osint_cache()
    monkeypatch.setenv("VT_API_KEY", "vt-secret-value-never-log")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "abuse-secret-value-never-log")
    org_id = uuid4()
    hits = {"vt": 0, "abuse": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if "virustotal.com" in str(req.url):
            hits["vt"] += 1
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {"last_analysis_stats": {"malicious": 3, "suspicious": 1}}
                    }
                },
            )
        hits["abuse"] += 1
        return httpx.Response(429, json={"errors": []})

    first = run_unified_osint_search(
        org_id=org_id,
        indicator="8.8.8.8",
        providers=["virustotal", "abuseipdb"],
        transport=_mock_transport(handler),
    )
    by_p = {r["provider"]: r for r in first["results"]}  # type: ignore[union-attr]
    assert by_p["virustotal"]["status"] == "ok"
    assert by_p["virustotal"]["verdict"] == "malicious"
    assert by_p["virustotal"]["malicious_count"] == 3
    assert by_p["virustotal"]["cached"] is False
    # Partial failure isolation: 429 on AbuseIPDB did not break VT
    assert by_p["abuseipdb"]["status"] == "rate_limited"
    assert "vt-secret-value-never-log" not in json.dumps(first)
    assert "abuse-secret-value-never-log" not in json.dumps(first)

    # Second call hits TTL cache for VT (no duplicate VT HTTP request)
    second = run_unified_osint_search(
        org_id=org_id,
        indicator="8.8.8.8",
        providers=["virustotal"],
        transport=_mock_transport(handler),
    )
    assert hits["vt"] == 1
    assert second["results"][0]["cached"] is True  # type: ignore[index]

    # force_refresh bypasses TTL cache
    third = run_unified_osint_search(
        org_id=org_id,
        indicator="8.8.8.8",
        providers=["virustotal"],
        force_refresh=True,
        transport=_mock_transport(handler),
    )
    assert hits["vt"] == 2
    assert third["results"][0]["cached"] is False  # type: ignore[index]
