from __future__ import annotations

from app.modules.sources.presets import OSINT_PIVOT_CATALOG, PUBLIC_SOURCE_PRESETS
from app.modules.sources.schemas import CreateSourceRequest
from tests.test_sources import _build_client


def test_curated_62_presets_valid_and_unique() -> None:
    assert len(PUBLIC_SOURCE_PRESETS) == 62
    urls = [p["url"].lower() for p in PUBLIC_SOURCE_PRESETS]
    assert len(set(urls)) == 62, "Duplicate URLs detected in PUBLIC_SOURCE_PRESETS"

    india_count = sum(1 for p in PUBLIC_SOURCE_PRESETS if p["region"] == "india")
    assert india_count == 12

    for preset in PUBLIC_SOURCE_PRESETS:
        req = CreateSourceRequest(
            name=preset["name"],
            url=preset["url"],
            source_type=preset["source_type"],  # type: ignore[arg-type]
            category=preset["category"],  # type: ignore[arg-type]
            region=preset["region"],
            poll_interval_minutes=preset["poll_interval_minutes"],
            reliability_tier=preset["reliability_tier"],  # type: ignore[arg-type]
            reliability_notes=preset["reliability_notes"],
            scope="shared",
        )
        assert req.url.startswith("https://")


def test_osint_pivots_endpoint_filters_by_artifact_type() -> None:
    assert len(OSINT_PIVOT_CATALOG) >= 18
    client, _user, _sess = _build_client("analyst")

    all_resp = client.get("/api/v1/sources/osint-pivots")
    assert all_resp.status_code == 200
    body = all_resp.json()
    assert body["total"] == len(OSINT_PIVOT_CATALOG)
    assert "TLP:RED" in body["tlp_warning"]

    ip_resp = client.get("/api/v1/sources/osint-pivots?artifact_type=ip")
    assert ip_resp.status_code == 200
    ip_names = {item["name"] for item in ip_resp.json()["items"]}
    assert {"Shodan", "GreyNoise Visualizer", "BGP.he.net", "IPinfo"}.issubset(ip_names)

    dom_resp = client.get("/api/v1/sources/osint-pivots?artifact_type=domain")
    assert dom_resp.status_code == 200
    dom_names = {item["name"] for item in dom_resp.json()["items"]}
    assert {"crt.sh", "ViewDNS.info", "MXToolbox", "Wayback Machine", "urlscan.io"}.issubset(
        dom_names
    )
