from __future__ import annotations

import argparse
import json
from pathlib import Path


def map_source_type(connector_mode: str) -> str:
    return {
        "rss": "rss",
        "json_api": "json_api",
        "html_parser": "advisory_feed",
        "manual_watch": "manual",
    }.get(connector_mode, "manual")


def map_category(item: dict) -> str:
    tier = int(item["tier"])
    name = item["name"].lower()
    mode = item["connector_mode"]
    if "cert-in" in name or "nciipc" in name:
        return "cert_advisory"
    if tier in (1, 2, 3) or mode == "json_api" and "nvd" in name or "cve" in name or "kev" in name:
        return "vulnerability"
    if tier == 4:
        return "ioc_feed"
    if tier == 5:
        return "threat_research"
    return "news"


def map_reliability(tier: int) -> str:
    return {
        1: "A_completely_reliable",
        2: "A_completely_reliable",
        3: "B_usually_reliable",
        4: "B_usually_reliable",
        5: "C_fairly_reliable",
        6: "B_usually_reliable",
    }.get(tier, "C_fairly_reliable")


def sql_escape(value: str) -> str:
    return value.replace("'", "''")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate idempotent SQL for Tier 1-6 sources.")
    parser.add_argument("--catalog", default="scripts/tier_sources_catalog.json")
    parser.add_argument("--out-sql", default="scripts/tier_sources_upsert.sql")
    args = parser.parse_args()

    rows = json.loads(Path(args.catalog).read_text(encoding="utf-8"))
    lines = [
        "-- Idempotent shared intelligence_sources seed for Tiers 1-6",
        "BEGIN;",
    ]
    enabled_count = 0
    for item in rows:
        source_type = map_source_type(item["connector_mode"])
        category = map_category(item)
        reliability = map_reliability(int(item["tier"]))
        region = item.get("region", "global")
        is_enabled = item["connector_mode"] != "manual_watch" and item["auth_mode"] == "none"
        if is_enabled:
            enabled_count += 1
        notes = f"tier={item['tier']};connector={item['connector_mode']};auth={item['auth_mode']};tone={item['badge_tone']}"
        lines.append(
            "INSERT INTO intelligence_sources "
            "(organization_id, name, url, source_type, category, region, is_enabled, reliability_tier, reliability_notes) "
            f"SELECT NULL, '{sql_escape(item['name'])}', '{sql_escape(item['url'])}', "
            f"'{source_type}', '{category}', '{sql_escape(region)}', "
            f"{'true' if is_enabled else 'false'}, '{reliability}', '{sql_escape(notes)}' "
            "WHERE NOT EXISTS ("
            f"SELECT 1 FROM intelligence_sources WHERE organization_id IS NULL AND lower(url) = lower('{sql_escape(item['url'])}')"
            ");"
        )
    lines.append("COMMIT;")

    out = Path(args.out_sql)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {len(rows)} idempotent inserts -> {out} (auto-enabled={enabled_count})")


if __name__ == "__main__":
    main()
