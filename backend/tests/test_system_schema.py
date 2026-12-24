from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def test_system_schema_returns_declared_metadata_without_database() -> None:
    settings = Settings(_env_file=None, env="test")
    client = TestClient(create_app(settings=settings))

    response = client.get("/api/v1/system/schema")

    assert response.status_code == 200
    assert response.headers.get("X-Request-ID")
    body = response.json()

    assert body["app"] == "THREATNEX"
    assert body["version"] == "0.2.2"
    assert body["environment"] == "test"
    assert body["source"] == "declared_metadata"
    assert body["request_id"] == response.headers["X-Request-ID"]

    db_cfg = body["database_config"]
    assert db_cfg["configured"] is False
    assert db_cfg["dialect"] is None
    assert db_cfg["masked_url"] is None
    assert db_cfg["pool_size"] == 5
    assert db_cfg["max_overflow"] == 5
    assert db_cfg["pool_timeout_seconds"] == 10
    assert db_cfg["pool_recycle_seconds"] == 1800
    assert db_cfg["connect_timeout_seconds"] == 5

    migrations = body["migrations"]
    assert migrations["head_revision"] == "20261225_0038"
    assert migrations["total_revisions"] == 38
    assert migrations["live_state"] == "not_verified_live"
    assert migrations["revisions"][0]["revision"] == "20261225_0038"
    assert migrations["revisions"][0]["down_revision"] == "20261225_0037"
    assert migrations["revisions"][0]["is_head"] is True

    table_names = [t["name"] for t in body["tables"]]
    assert table_names == [
        "ai_assistant_runs",
        "ai_provider_configs",
        "analyst_notes",
        "analyst_tasks",
        "audit_logs",
        "campaign_links",
        "campaigns",
        "certin_advisories",
        "content_processing_runs",
        "correlation_runs",
        "detection_rules",
        "enrichment_provider_configs",
        "entity_correlation_runs",
        "entity_correlations",
        "feed_fetch_runs",
        "hunt_case_decisions",
        "hunt_cases",
        "hunt_edges",
        "hunt_evidence",
        "hunt_internal_searches",
        "hunt_nodes",
        "hunt_queue_items",
        "hunt_timeline_events",
        "intel_requirements",
        "intelligence_bookmarks",
        "intelligence_correlations",
        "intelligence_items",
        "intelligence_sources",
        "investigation_playbooks",
        "ioc_enrichment_records",
        "ioc_enrichment_runs",
        "ioc_import_batches",
        "ioc_import_items",
        "ioc_reputation_results",
        "ioc_risk_assessments",
        "iocs",
        "malware_families",
        "malware_references",
        "mitre_mappings",
        "mitre_tactics",
        "mitre_techniques",
        "notification_rules",
        "notifications",
        "org_assets",
        "organizations",
        "playbook_runs",
        "report_evidence_links",
        "report_export_jobs",
        "report_versions",
        "retention_policies",
        "saved_searches",
        "shift_handovers",
        "stix_exchange_runs",
        "taxii_connections",
        "threat_actor_evidence",
        "threat_actors",
        "threat_reports",
        "topic_recommendation_decisions",
        "topic_recommendations",
        "user_sessions",
        "user_settings",
        "users",
        "vulnerabilities",
        "vulnerability_links",
        "workspace_state",
    ]

    by_name = {t["name"]: t for t in body["tables"]}
    org_checks = {
        c["name"] for c in by_name["organizations"]["constraints"] if c["type"] == "CHECK"
    }
    assert org_checks == {
        "ck_organizations_name_not_blank",
        "ck_organizations_slug_normalized",
    }

    user_checks = {c["name"] for c in by_name["users"]["constraints"] if c["type"] == "CHECK"}
    assert user_checks == {
        "ck_users_email_normalized",
        "ck_users_failed_login_non_negative",
        "ck_users_role_valid",
    }

    user_cols = {c["name"] for c in by_name["users"]["columns"]}
    assert "password" not in user_cols
    assert "password_hash" in user_cols
    user_fks = [c for c in by_name["users"]["constraints"] if c["type"] == "FOREIGN KEY"]
    assert len(user_fks) == 1
    assert "organizations.id" in user_fks[0]["definition"]


def test_system_schema_masks_database_credentials() -> None:
    secret_user = "leak_inspector_user"
    secret_pass = "SuperSecretSchemaPass99!"
    settings = Settings(
        _env_file=None,
        env="test",
        database_url=(
            f"postgresql+psycopg://{secret_user}:{secret_pass}"
            "@db.example.invalid:5432/threatnex_test?sslmode=require"
        ),
        database_pool_size=3,
        database_max_overflow=2,
    )
    client = TestClient(create_app(settings=settings))

    response = client.get("/api/v1/system/schema")

    assert response.status_code == 200
    raw_text = response.text
    assert secret_user not in raw_text
    assert secret_pass not in raw_text

    db_cfg = response.json()["database_config"]
    assert db_cfg["configured"] is True
    assert db_cfg["dialect"] == "postgresql+psycopg"
    assert db_cfg["masked_url"] == (
        "postgresql+psycopg://***:***@db.example.invalid:5432/threatnex_test?sslmode=require"
    )
    assert db_cfg["pool_size"] == 3
    assert db_cfg["max_overflow"] == 2
