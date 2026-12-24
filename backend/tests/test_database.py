from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.core.config import Settings
from app.core.database import (
    DatabaseManager,
    DatabaseNotConfiguredError,
    build_engine_kwargs,
)
from app.db import Base, Organization, User, session_scope

BACKEND_DIR = Path(__file__).resolve().parents[1]


def test_engine_kwargs_reflect_settings_and_pre_ping() -> None:
    settings = Settings(
        _env_file=None,
        database_pool_size=4,
        database_max_overflow=6,
        database_pool_timeout=15,
        database_pool_recycle=900,
        database_connect_timeout=3,
    )
    kwargs = build_engine_kwargs(settings)

    assert kwargs["pool_size"] == 4
    assert kwargs["max_overflow"] == 6
    assert kwargs["pool_timeout"] == 15
    assert kwargs["pool_recycle"] == 900
    assert kwargs["pool_pre_ping"] is True
    assert kwargs["connect_args"] == {"connect_timeout": 3}


def test_unconfigured_manager_reports_not_configured_and_blocks_sessions() -> None:
    manager = DatabaseManager(Settings(_env_file=None))
    manager.initialize()

    assert manager.is_configured is False
    assert manager.engine is None

    health = manager.check_connection()
    assert health.configured is False
    assert health.status == "not_configured"

    with pytest.raises(DatabaseNotConfiguredError):
        manager.create_session()


def test_connection_failure_is_handled_without_raising_or_leaking_credentials() -> None:
    settings = Settings(
        _env_file=None,
        database_url="postgresql+psycopg://app:UltraSecret@127.0.0.1:5432/threatnex_test",
    )
    manager = DatabaseManager(settings)
    fake_engine = MagicMock()
    fake_engine.connect.side_effect = OperationalError(
        "SELECT 1", {}, Exception("connection refused")
    )
    manager._engine = fake_engine

    result = manager.check_connection()

    assert result.configured is True
    assert result.status == "unavailable"
    assert "UltraSecret" not in result.detail
    assert "app:" not in result.detail
    manager.dispose()
    fake_engine.dispose.assert_called_once()


def test_session_scope_closes_on_success_and_rolls_back_on_exception() -> None:
    fake_session = MagicMock()
    manager = MagicMock(spec=DatabaseManager)
    manager.create_session.return_value = fake_session

    with session_scope(manager) as session:
        assert session is fake_session

    fake_session.rollback.assert_not_called()
    fake_session.close.assert_called_once()

    fake_session_err = MagicMock()
    manager.create_session.return_value = fake_session_err

    with pytest.raises(RuntimeError, match="boom"):
        with session_scope(manager):
            raise RuntimeError("boom")

    fake_session_err.rollback.assert_called_once()
    fake_session_err.close.assert_called_once()


def test_foundation_model_metadata_and_constraints() -> None:
    tables = Base.metadata.tables
    assert set(tables.keys()) == {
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
        "hunt_cases",
        "hunt_edges",
        "hunt_evidence",
        "hunt_nodes",
        "hunt_timeline_events",
        "intelligence_bookmarks",
        "intelligence_correlations",
        "intelligence_items",
        "intelligence_sources",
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
        "organizations",
        "report_evidence_links",
        "report_export_jobs",
        "report_versions",
        "retention_policies",
        "saved_searches",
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
        "hunt_case_decisions",
        "hunt_internal_searches",
        "hunt_queue_items",
        "intel_requirements",
        "investigation_playbooks",
        "org_assets",
        "playbook_runs",
        "shift_handovers",
        "workspace_state",
    }

    org_table = tables["organizations"]
    assert set(org_table.columns.keys()) == {
        "id",
        "name",
        "slug",
        "is_active",
        "created_at",
        "updated_at",
    }
    assert org_table.c.created_at.type.timezone is True
    assert org_table.c.updated_at.type.timezone is True

    user_table = tables["users"]
    assert set(user_table.columns.keys()) == {
        "id",
        "organization_id",
        "email",
        "display_name",
        "role",
        "password_hash",
        "failed_login_attempts",
        "locked_until",
        "last_login_at",
        "is_active",
        "created_at",
        "updated_at",
    }
    # Explicitly verify zero plaintext password columns exist
    assert "password" not in user_table.columns
    assert user_table.c.password_hash.nullable is True
    assert user_table.c.organization_id.nullable is True
    assert user_table.c.created_at.type.timezone is True
    assert user_table.c.updated_at.type.timezone is True

    fk_targets = {fk.target_fullname for fk in user_table.foreign_keys}
    assert fk_targets == {"organizations.id"}

    # Verify session table stores SHA-256 hashes only (never raw tokens)
    session_table = tables["user_sessions"]
    assert "token" not in session_table.columns
    assert "token_hash" in session_table.columns
    assert "csrf_token_hash" in session_table.columns

    # Verify Python-side normalizers
    org = Organization(name="  CERT Analyst Unit  ", slug="  CERT-UNIT  ")
    assert org.name == "CERT Analyst Unit"
    assert org.slug == "cert-unit"

    user = User(email="  Analyst@Threatnex.Local  ")
    assert user.email == "analyst@threatnex.local"


def test_alembic_configuration_and_initial_migration_chain() -> None:
    alembic_ini = BACKEND_DIR / "alembic.ini"
    assert alembic_ini.exists()

    cfg = AlembicConfig(str(alembic_ini))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))

    # Credentials must never be hardcoded in alembic.ini
    assert cfg.get_main_option("sqlalchemy.url", "").strip() == ""

    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert heads == ["20261225_0038"]

    initial = script.get_revision("20261217_0001")
    assert initial is not None
    assert initial.down_revision is None
    assert callable(getattr(initial.module, "upgrade", None))
    assert callable(getattr(initial.module, "downgrade", None))

    auth_rev = script.get_revision("20261219_0002")
    assert auth_rev is not None
    assert auth_rev.down_revision == "20261217_0001"
    assert callable(getattr(auth_rev.module, "upgrade", None))
    assert callable(getattr(auth_rev.module, "downgrade", None))

    rbac_rev = script.get_revision("20261219_0003")
    assert rbac_rev is not None
    assert rbac_rev.down_revision == "20261219_0002"
    assert callable(getattr(rbac_rev.module, "upgrade", None))
    assert callable(getattr(rbac_rev.module, "downgrade", None))

    settings_rev = script.get_revision("20261219_0004")
    assert settings_rev is not None
    assert settings_rev.down_revision == "20261219_0003"
    assert callable(getattr(settings_rev.module, "upgrade", None))
    assert callable(getattr(settings_rev.module, "downgrade", None))

    workspace_rev = script.get_revision("20261219_0005")
    assert workspace_rev is not None
    assert workspace_rev.down_revision == "20261219_0004"
    assert callable(getattr(workspace_rev.module, "upgrade", None))
    assert callable(getattr(workspace_rev.module, "downgrade", None))

    sources_rev = script.get_revision("20261219_0006")
    assert sources_rev is not None
    assert sources_rev.down_revision == "20261219_0005"
    assert callable(getattr(sources_rev.module, "upgrade", None))
    assert callable(getattr(sources_rev.module, "downgrade", None))

    feeds_rev = script.get_revision("20261219_0007")
    assert feeds_rev is not None
    assert feeds_rev.down_revision == "20261219_0006"
    assert callable(getattr(feeds_rev.module, "upgrade", None))
    assert callable(getattr(feeds_rev.module, "downgrade", None))

    certin_rev = script.get_revision("20261219_0008")
    assert certin_rev is not None
    assert certin_rev.down_revision == "20261219_0007"
    assert callable(getattr(certin_rev.module, "upgrade", None))
    assert callable(getattr(certin_rev.module, "downgrade", None))

    global_rev = script.get_revision("20261219_0009")
    assert global_rev is not None
    assert global_rev.down_revision == "20261219_0008"
    assert callable(getattr(global_rev.module, "upgrade", None))
    assert callable(getattr(global_rev.module, "downgrade", None))

    search_rev = script.get_revision("20261219_0010")
    assert search_rev is not None
    assert search_rev.down_revision == "20261219_0009"
    assert callable(getattr(search_rev.module, "upgrade", None))
    assert callable(getattr(search_rev.module, "downgrade", None))

    processing_rev = script.get_revision("20261219_0011")
    assert processing_rev is not None
    assert processing_rev.down_revision == "20261219_0010"
    assert callable(getattr(processing_rev.module, "upgrade", None))
    assert callable(getattr(processing_rev.module, "downgrade", None))

    corr_rev = script.get_revision("20261219_0012")
    assert corr_rev is not None
    assert corr_rev.down_revision == "20261219_0011"
    assert callable(getattr(corr_rev.module, "upgrade", None))
    assert callable(getattr(corr_rev.module, "downgrade", None))

    bm_rev = script.get_revision("20261219_0013")
    assert bm_rev is not None
    assert bm_rev.down_revision == "20261219_0012"
    assert callable(getattr(bm_rev.module, "upgrade", None))
    assert callable(getattr(bm_rev.module, "downgrade", None))

    ioc_rev = script.get_revision("20261219_0014")
    assert ioc_rev is not None
    assert ioc_rev.down_revision == "20261219_0013"
    assert callable(getattr(ioc_rev.module, "upgrade", None))
    assert callable(getattr(ioc_rev.module, "downgrade", None))

    import_rev = script.get_revision("20261219_0015")
    assert import_rev is not None
    assert import_rev.down_revision == "20261219_0014"
    assert callable(getattr(import_rev.module, "upgrade", None))
    assert callable(getattr(import_rev.module, "downgrade", None))

    cls_rev = script.get_revision("20261219_0016")
    assert cls_rev is not None
    assert cls_rev.down_revision == "20261219_0015"
    assert callable(getattr(cls_rev.module, "upgrade", None))
    assert callable(getattr(cls_rev.module, "downgrade", None))

    enr_rev = script.get_revision("20261219_0017")
    assert enr_rev is not None
    assert enr_rev.down_revision == "20261219_0016"
    assert callable(getattr(enr_rev.module, "upgrade", None))
    assert callable(getattr(enr_rev.module, "downgrade", None))

    risk_rev = script.get_revision("20261219_0018")
    assert risk_rev is not None
    assert risk_rev.down_revision == "20261219_0017"
    assert callable(getattr(risk_rev.module, "upgrade", None))
    assert callable(getattr(risk_rev.module, "downgrade", None))

    ta_rev = script.get_revision("20261219_0019")
    assert ta_rev is not None
    assert ta_rev.down_revision == "20261219_0018"
    assert callable(getattr(ta_rev.module, "upgrade", None))
    assert callable(getattr(ta_rev.module, "downgrade", None))

    mw_rev = script.get_revision("20261219_0020")
    assert mw_rev is not None
    assert mw_rev.down_revision == "20261219_0019"
    assert callable(getattr(mw_rev.module, "upgrade", None))
    assert callable(getattr(mw_rev.module, "downgrade", None))

    cmp_rev = script.get_revision("20261219_0021")
    assert cmp_rev is not None
    assert cmp_rev.down_revision == "20261219_0020"
    assert callable(getattr(cmp_rev.module, "upgrade", None))
    assert callable(getattr(cmp_rev.module, "downgrade", None))

    vuln_rev = script.get_revision("20261219_0022")
    assert vuln_rev is not None
    assert vuln_rev.down_revision == "20261219_0021"
    assert callable(getattr(vuln_rev.module, "upgrade", None))
    assert callable(getattr(vuln_rev.module, "downgrade", None))

    motion_rev = script.get_revision("20261219_0023")
    assert motion_rev is not None
    assert motion_rev.down_revision == "20261219_0022"
    assert callable(getattr(motion_rev.module, "upgrade", None))
    assert callable(getattr(motion_rev.module, "downgrade", None))

    rpt_rev = script.get_revision("20261219_0024")
    assert rpt_rev is not None
    assert rpt_rev.down_revision == "20261219_0023"
    assert callable(getattr(rpt_rev.module, "upgrade", None))
    assert callable(getattr(rpt_rev.module, "downgrade", None))

    hunt_rev = script.get_revision("20261219_0025")
    assert hunt_rev is not None
    assert hunt_rev.down_revision == "20261219_0024"
    assert callable(getattr(hunt_rev.module, "upgrade", None))
    assert callable(getattr(hunt_rev.module, "downgrade", None))

    rec_rev = script.get_revision("20261219_0026")
    assert rec_rev is not None
    assert rec_rev.down_revision == "20261219_0025"
    assert callable(getattr(rec_rev.module, "upgrade", None))
    assert callable(getattr(rec_rev.module, "downgrade", None))

    prov_rev = script.get_revision("20261219_0027")
    assert prov_rev is not None
    assert prov_rev.down_revision == "20261219_0026"
    assert callable(getattr(prov_rev.module, "upgrade", None))
    assert callable(getattr(prov_rev.module, "downgrade", None))

    mitre_rev = script.get_revision("20261219_0028")
    assert mitre_rev is not None
    assert mitre_rev.down_revision == "20261219_0027"
    assert callable(getattr(mitre_rev.module, "upgrade", None))
    assert callable(getattr(mitre_rev.module, "downgrade", None))

    corr_rev = script.get_revision("20261219_0029")
    assert corr_rev is not None
    assert corr_rev.down_revision == "20261219_0028"
    assert callable(getattr(corr_rev.module, "upgrade", None))
    assert callable(getattr(corr_rev.module, "downgrade", None))

    ai_rev = script.get_revision("20261219_0030")
    assert ai_rev is not None
    assert ai_rev.down_revision == "20261219_0029"
    assert callable(getattr(ai_rev.module, "upgrade", None))
    assert callable(getattr(ai_rev.module, "downgrade", None))

    stix_rev = script.get_revision("20261219_0031")
    assert stix_rev is not None
    assert stix_rev.down_revision == "20261219_0030"
    assert callable(getattr(stix_rev.module, "upgrade", None))
    assert callable(getattr(stix_rev.module, "downgrade", None))

    notif_rev = script.get_revision("20261219_0032")
    assert notif_rev is not None
    assert notif_rev.down_revision == "20261219_0031"
    assert callable(getattr(notif_rev.module, "upgrade", None))
    assert callable(getattr(notif_rev.module, "downgrade", None))

    det_rev = script.get_revision("20261219_0033")
    assert det_rev is not None
    assert det_rev.down_revision == "20261219_0032"
    assert callable(getattr(det_rev.module, "upgrade", None))
    assert callable(getattr(det_rev.module, "downgrade", None))

    for rev_id, prev_id in (
        ("20261225_0034", "20261219_0033"),
        ("20261225_0035", "20261225_0034"),
        ("20261225_0036", "20261225_0035"),
        ("20261225_0037", "20261225_0036"),
        ("20261225_0038", "20261225_0037"),
    ):
        rev = script.get_revision(rev_id)
        assert rev is not None
        assert rev.down_revision == prev_id
        assert callable(getattr(rev.module, "upgrade", None))
        assert callable(getattr(rev.module, "downgrade", None))


@pytest.mark.postgres_integration
def test_postgres_live_connectivity_and_schema_smoke() -> None:
    """Integration test — runs ONLY when THREATNEX_TEST_DATABASE_URL is explicitly set."""
    test_db_url = os.environ.get("THREATNEX_TEST_DATABASE_URL", "").strip()
    if not test_db_url:
        pytest.skip(
            "THREATNEX_TEST_DATABASE_URL not set; skipping live PostgreSQL integration test."
        )

    settings = Settings(_env_file=None, env="test", database_url=test_db_url)
    manager = DatabaseManager(settings)
    manager.initialize()
    try:
        health = manager.check_connection()
        assert health.configured is True
        assert health.status == "connected"
        assert health.latency_ms is not None

        with session_scope(manager) as session:
            value = session.execute(text("SELECT 1")).scalar()
            assert value == 1
    finally:
        manager.dispose()
