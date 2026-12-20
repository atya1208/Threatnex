from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseHealthResult, DatabaseManager
from app.db.models import AuditLog, User, UserSession, UserSettings
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.security.crypto import hash_token_sha256

dashboard_router = importlib.import_module("app.modules.dashboard.router")
settings_router = importlib.import_module("app.modules.settings.router")


def _build_client(role: str, *, with_org: bool = True) -> tuple[TestClient, User, UserSession]:
    org_id = uuid4() if with_org else None
    user = User(
        id=uuid4(),
        organization_id=org_id,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        role=role,
        is_active=True,
        created_at=datetime.now(UTC),
    )
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=org_id,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("valid-csrf"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    fake_db = MagicMock()
    manager = MagicMock(spec=DatabaseManager)
    manager.is_configured = True
    manager.create_session.return_value = fake_db
    manager.check_connection.return_value = DatabaseHealthResult(
        configured=True,
        status="connected",
        latency_ms=12.4,
        detail="Connected",
    )
    manager.initialize.return_value = None
    manager.dispose.return_value = None

    app = create_app(settings=Settings(_env_file=None, env="test"), db_manager=manager)
    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "tok")
    return client, user, sess


def test_dashboard_summary_admin_sees_kpis_and_redacted_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, admin, _ = _build_client("admin")
    monkeypatch.setattr(dashboard_router, "set_tenant_context", lambda *_a, **_kw: None)

    audit_entry = AuditLog(
        id=uuid4(),
        organization_id=admin.organization_id,
        actor_user_id=admin.id,
        action="settings.updated",
        target_type="user_settings",
        target_id=str(admin.id),
        details={"theme": "light", "password": "MustBeHidden"},
        created_at=datetime.now(UTC),
    )

    class _ExecResult:
        def __init__(self, scalar: object = None, rows: list[AuditLog] | None = None) -> None:
            self._scalar = scalar
            self._rows = rows or []

        def scalar_one(self) -> object:
            return self._scalar

        def scalar_one_or_none(self) -> object:
            return self._scalar

        def scalars(self) -> _ExecResult:
            return self

        def all(self) -> list[AuditLog]:
            return self._rows

    # Order: total_users, active_users, active_sessions,
    # open_tasks, high_priority_tasks, total_notes,
    # total_sources, enabled_sources, total_intel_items, failing_sources,
    # total_certin_advisories, critical_high_certin_advisories,
    # global_feed_items, all_visible_sources (for stale count),
    # processed_intel_items, pending_processing_items,
    # total_correlations, duplicate_links,
    # total_bookmarks, archived_bookmarks,
    # total_iocs, high_critical_iocs, total_import_batches,
    # warning_iocs, non_routable_iocs,
    # audit_events_7d, recent_rows
    class _SourcesExec:
        def scalars(self) -> _SourcesExec:
            return self

        def all(self) -> list[object]:
            return []

    responses: list[object] = [
        _ExecResult(scalar=5),
        _ExecResult(scalar=4),
        _ExecResult(scalar=2),
        _ExecResult(scalar=6),
        _ExecResult(scalar=2),
        _ExecResult(scalar=9),
        _ExecResult(scalar=7),
        _ExecResult(scalar=5),
        _ExecResult(scalar=42),
        _ExecResult(scalar=1),
        _ExecResult(scalar=10),
        _ExecResult(scalar=4),
        _ExecResult(scalar=32),
        _SourcesExec(),
        _ExecResult(scalar=30),
        _ExecResult(scalar=12),
        _ExecResult(scalar=8),
        _ExecResult(scalar=3),
        _ExecResult(scalar=9),
        _ExecResult(scalar=2),
        _ExecResult(scalar=20),
        _ExecResult(scalar=7),
        _ExecResult(scalar=6),
        _ExecResult(scalar=8),
        _ExecResult(scalar=3),
        _ExecResult(scalar=4),
        _ExecResult(scalar=2),
        _SourcesExec(),
        _ExecResult(scalar=5),
        _ExecResult(scalar=2),
        _ExecResult(scalar=6),
        _ExecResult(scalar=3),
        _ExecResult(scalar=8),
        _ExecResult(scalar=4),
        _ExecResult(scalar=10),
        _ExecResult(scalar=3),
        _ExecResult(scalar=12),
        _ExecResult(scalar=4),
        _ExecResult(scalar=13),
        _ExecResult(scalar=5),
        _ExecResult(scalar=18),
        _ExecResult(scalar=4),
        _ExecResult(scalar=3),
        _ExecResult(scalar=7),
        _ExecResult(scalar=1),
        _ExecResult(scalar=9),
        _ExecResult(scalar=15),
        _ExecResult(scalar=6),
        _ExecResult(scalar=3),
        _ExecResult(scalar="healthy"),
        _ExecResult(scalar=8),
        _ExecResult(scalar=4),
        _ExecResult(scalar=10),
        _ExecResult(scalar=11),
        _ExecResult(rows=[audit_entry]),
    ]
    fake_db = MagicMock()
    fake_db.execute.side_effect = responses
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    resp = client.get("/api/v1/dashboard/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert body["kpis"] == {
        "total_users": 5,
        "active_users": 4,
        "active_sessions": 2,
        "audit_events_last_7d": 11,
        "open_tasks": 6,
        "high_priority_tasks": 2,
        "total_notes": 9,
        "total_sources": 7,
        "enabled_sources": 5,
        "total_intel_items": 42,
        "failing_sources": 1,
        "total_certin_advisories": 10,
        "critical_high_certin_advisories": 4,
        "global_feed_items": 32,
        "stale_sources": 0,
        "processed_intel_items": 30,
        "pending_processing_items": 12,
        "total_correlations": 8,
        "duplicate_links": 3,
        "total_bookmarks": 9,
        "archived_bookmarks": 2,
        "total_iocs": 20,
        "high_critical_iocs": 7,
        "total_import_batches": 6,
        "warning_iocs": 8,
        "non_routable_iocs": 3,
        "enriched_iocs": 4,
        "enrichment_failures": 2,
        "high_risk_iocs": 0,
        "unknown_risk_iocs": 0,
        "total_threat_actors": 5,
        "active_threat_actors": 2,
        "total_malware_families": 6,
        "active_malware_families": 3,
        "total_campaigns": 8,
        "active_campaigns": 4,
        "total_vulnerabilities": 10,
        "kev_vulnerabilities": 3,
        "total_reports": 12,
        "approved_reports": 4,
        "total_hunt_cases": 13,
        "active_hunt_cases": 5,
        "open_recommendations": 14,
        "converted_recommendations": 3,
        "enabled_providers": 7,
        "degraded_providers": 1,
        "mapped_mitre_techniques": 9,
        "total_entity_correlations": 15,
        "confirmed_entity_correlations": 6,
        "ai_drafts_pending_review": 3,
        "local_ai_status": "healthy",
        "stix_exchange_runs_total": 8,
        "unread_notifications": 4,
        "total_detection_rules": 10,
    }
    assert body["audit_restricted"] is False
    assert len(body["recent_audit_events"]) == 1
    assert body["recent_audit_events"][0]["details"]["password"] == "[REDACTED]"
    assert "MustBeHidden" not in resp.text
    assert body["system"]["database_status"] == "connected"
    assert body["system"]["schema_head"] == "20261219_0033"
    assert body["system"]["total_migrations"] == 33


def test_dashboard_summary_non_admin_hides_audit_feed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _, _ = _build_client("analyst")
    monkeypatch.setattr(dashboard_router, "set_tenant_context", lambda *_a, **_kw: None)

    class _ExecResult:
        def __init__(self, scalar: object) -> None:
            self._scalar = scalar

        def scalar_one(self) -> object:
            return self._scalar

        def scalar_one_or_none(self) -> object:
            return self._scalar

    class _SourcesExec:
        def scalars(self) -> _SourcesExec:
            return self

        def all(self) -> list[object]:
            return []

    fake_db = MagicMock()
    fake_db.execute.side_effect = [
        _ExecResult(3),
        _ExecResult(3),
        _ExecResult(1),
        _ExecResult(4),
        _ExecResult(1),
        _ExecResult(2),
        _ExecResult(6),
        _ExecResult(4),
        _ExecResult(19),
        _ExecResult(1),
        _ExecResult(8),
        _ExecResult(3),
        _ExecResult(11),
        _SourcesExec(),
        _ExecResult(15),
        _ExecResult(4),
        _ExecResult(5),
        _ExecResult(2),
        _ExecResult(4),
        _ExecResult(1),
        _ExecResult(12),
        _ExecResult(3),
        _ExecResult(4),
        _ExecResult(5),
        _ExecResult(2),
        _ExecResult(3),
        _ExecResult(1),
        _SourcesExec(),
        _ExecResult(4),
        _ExecResult(1),
        _ExecResult(7),
        _ExecResult(2),
        _ExecResult(9),
        _ExecResult(3),
        _ExecResult(14),
        _ExecResult(5),
        _ExecResult(16),
        _ExecResult(6),
        _ExecResult(17),
        _ExecResult(7),
        _ExecResult(10),
        _ExecResult(3),
        _ExecResult(2),
        _ExecResult(7),
        _ExecResult(2),
        _ExecResult(5),
        _ExecResult(12),
        _ExecResult(4),
        _ExecResult(2),
        _ExecResult(None),
        _ExecResult(5),
        _ExecResult(3),
        _ExecResult(7),
    ]
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    resp = client.get("/api/v1/dashboard/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert body["audit_restricted"] is True
    assert body["recent_audit_events"] == []
    assert body["kpis"]["audit_events_last_7d"] == 0
    assert body["kpis"]["total_users"] == 3
    assert body["kpis"]["open_tasks"] == 4
    assert body["kpis"]["high_priority_tasks"] == 1
    assert body["kpis"]["total_notes"] == 2
    assert body["kpis"]["total_sources"] == 6
    assert body["kpis"]["enabled_sources"] == 4
    assert body["kpis"]["total_intel_items"] == 19
    assert body["kpis"]["failing_sources"] == 1
    assert body["kpis"]["total_certin_advisories"] == 8
    assert body["kpis"]["critical_high_certin_advisories"] == 3
    assert body["kpis"]["global_feed_items"] == 11
    assert body["kpis"]["stale_sources"] == 0
    assert body["kpis"]["processed_intel_items"] == 15
    assert body["kpis"]["pending_processing_items"] == 4
    assert body["kpis"]["total_correlations"] == 5
    assert body["kpis"]["duplicate_links"] == 2
    assert body["kpis"]["total_bookmarks"] == 4
    assert body["kpis"]["archived_bookmarks"] == 1
    assert body["kpis"]["total_iocs"] == 12
    assert body["kpis"]["high_critical_iocs"] == 3
    assert body["kpis"]["total_import_batches"] == 4
    assert body["kpis"]["warning_iocs"] == 5
    assert body["kpis"]["non_routable_iocs"] == 2
    assert body["kpis"]["enriched_iocs"] == 3
    assert body["kpis"]["enrichment_failures"] == 1
    assert body["kpis"]["high_risk_iocs"] == 0
    assert body["kpis"]["unknown_risk_iocs"] == 0
    assert body["kpis"]["total_threat_actors"] == 4
    assert body["kpis"]["active_threat_actors"] == 1
    assert body["kpis"]["total_malware_families"] == 7
    assert body["kpis"]["active_malware_families"] == 2
    assert body["kpis"]["total_campaigns"] == 9
    assert body["kpis"]["active_campaigns"] == 3
    assert body["kpis"]["total_vulnerabilities"] == 14
    assert body["kpis"]["kev_vulnerabilities"] == 5
    assert body["kpis"]["total_reports"] == 16
    assert body["kpis"]["approved_reports"] == 6
    assert body["kpis"]["total_hunt_cases"] == 17
    assert body["kpis"]["active_hunt_cases"] == 7
    assert body["kpis"]["open_recommendations"] == 7
    assert body["kpis"]["converted_recommendations"] == 2
    assert body["kpis"]["enabled_providers"] == 7
    assert body["kpis"]["degraded_providers"] == 2
    assert body["kpis"]["mapped_mitre_techniques"] == 5
    assert body["kpis"]["total_entity_correlations"] == 12
    assert body["kpis"]["confirmed_entity_correlations"] == 4
    assert body["kpis"]["ai_drafts_pending_review"] == 2
    assert body["kpis"]["local_ai_status"] == "disabled"
    assert body["kpis"]["stix_exchange_runs_total"] == 5
    assert body["kpis"]["unread_notifications"] == 3
    assert body["kpis"]["total_detection_rules"] == 7


def test_dashboard_summary_without_org_returns_empty_restricted() -> None:
    client, _, _ = _build_client("viewer", with_org=False)
    resp = client.get("/api/v1/dashboard/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert body["audit_restricted"] is True
    assert body["kpis"]["total_users"] == 0
    assert body["recent_audit_events"] == []


def test_settings_me_defaults_and_org_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings_router, "set_tenant_context", lambda *_a, **_kw: None)

    client, _, _ = _build_client("analyst")
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    resp = client.get("/api/v1/settings/me")
    assert resp.status_code == 200
    assert resp.json() == {
        "theme": "dark",
        "timezone": "UTC",
        "density": "default",
        "auto_defang_iocs": True,
        "ai_assistant_enabled": False,
        "background_effect": "none",
        "reduced_motion_override": "system",
        "preferred_sectors": [],
        "preferred_regions": [],
    }

    no_org_client, _, _ = _build_client("analyst", with_org=False)
    assert no_org_client.get("/api/v1/settings/me").status_code == 403


def test_settings_patch_requires_csrf() -> None:
    client, _, _ = _build_client("analyst")
    resp = client.patch("/api/v1/settings/me", json={"theme": "light"})
    assert resp.status_code == 403


def test_settings_patch_validates_and_persists_with_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, user, sess = _build_client("analyst")
    client.app.dependency_overrides[require_csrf] = lambda: (sess, user)  # type: ignore[attr-defined]
    monkeypatch.setattr(settings_router, "set_tenant_context", lambda *_a, **_kw: None)

    audit_calls: list[dict[str, object]] = []

    def _capture_audit(_db: object, **kwargs: object) -> None:
        audit_calls.append(kwargs)

    monkeypatch.setattr(settings_router, "record_audit_event", _capture_audit)

    # Validation rejections
    bad_tz = client.patch(
        "/api/v1/settings/me",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"timezone": "Mars/Olympus_Mons"},
    )
    assert bad_tz.status_code == 422

    bad_theme = client.patch(
        "/api/v1/settings/me",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"theme": "neon"},
    )
    assert bad_theme.status_code == 422

    bad_density = client.patch(
        "/api/v1/settings/me",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"density": "gigantic"},
    )
    assert bad_density.status_code == 422

    bad_bg = client.patch(
        "/api/v1/settings/me",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"background_effect": "matrix"},
    )
    assert bad_bg.status_code == 422

    bad_motion = client.patch(
        "/api/v1/settings/me",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"reduced_motion_override": "turbo"},
    )
    assert bad_motion.status_code == 422

    too_many_sectors = client.patch(
        "/api/v1/settings/me",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"preferred_sectors": [f"s{i}" for i in range(21)]},
    )
    assert too_many_sectors.status_code == 422

    extra_field = client.patch(
        "/api/v1/settings/me",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"role": "admin"},
    )
    assert extra_field.status_code == 422

    # Valid update creates row and emits audit event
    existing: UserSettings | None = None
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = existing
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    resp = client.patch(
        "/api/v1/settings/me",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={
            "theme": "light",
            "timezone": "Asia/Kolkata",
            "density": "compact",
            "auto_defang_iocs": False,
            "ai_assistant_enabled": False,
            "background_effect": "snow",
            "reduced_motion_override": "reduce",
            "preferred_sectors": ["BFSI", "defence"],
            "preferred_regions": ["India"],
        },
    )
    assert resp.status_code == 200
    assert resp.json() == {
        "theme": "light",
        "timezone": "Asia/Kolkata",
        "density": "compact",
        "auto_defang_iocs": False,
        "ai_assistant_enabled": False,
        "background_effect": "snow",
        "reduced_motion_override": "reduce",
        "preferred_sectors": ["bfsi", "defence"],
        "preferred_regions": ["india"],
    }
    fake_db.add.assert_called_once()
    fake_db.commit.assert_called_once()
    assert len(audit_calls) == 1
    assert audit_calls[0]["action"] == "settings.updated"
    assert audit_calls[0]["details"] == {
        "theme": "light",
        "timezone": "Asia/Kolkata",
        "density": "compact",
        "auto_defang_iocs": False,
        "background_effect": "snow",
        "reduced_motion_override": "reduce",
        "preferred_sectors": ["bfsi", "defence"],
        "preferred_regions": ["india"],
    }
