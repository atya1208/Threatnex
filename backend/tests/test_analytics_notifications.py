from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    IOC,
    AIAssistantRun,
    AuditLog,
    CertInAdvisory,
    HuntCase,
    IntelligenceItem,
    IntelligenceSource,
    MitreMapping,
    Notification,
    NotificationRule,
    ThreatReport,
    User,
    UserSession,
    Vulnerability,
)
from app.main import create_app
from app.modules.analytics import router as analytics_router
from app.modules.analytics.router import build_analytics_overview
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.iocs.validator import neutralize_csv_cell
from app.modules.notifications import router as notif_router
from app.modules.notifications import service as notif_service
from app.modules.notifications.schemas import NotificationRuleCreateRequest
from app.modules.security.crypto import hash_token_sha256


class _ScalarRes:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)


class _ExecRes:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> _ScalarRes:
        return _ScalarRes(self._rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None


class _InMemoryDB:
    def __init__(self) -> None:
        self.intel: list[Any] = []
        self.iocs: list[Any] = []
        self.advisories: list[Any] = []
        self.sources: list[Any] = []
        self.mitre: list[Any] = []
        self.reports: list[Any] = []
        self.hunts: list[Any] = []
        self.ai_runs: list[Any] = []
        self.vulns: list[Any] = []
        self.rules: list[NotificationRule] = []
        self.notifications: list[Notification] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, NotificationRule):
            self.rules.append(obj)
        elif isinstance(obj, Notification):
            self.notifications.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        pass

    def execute(self, stmt: Any) -> _ExecRes:
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        params = list(stmt.compile().params.values())
        uuids = [v for v in params if isinstance(v, UUID)]
        strs = [v for v in params if isinstance(v, str)]
        if entity is IntelligenceItem:
            return _ExecRes(self.intel)
        if entity is IOC:
            return _ExecRes(self.iocs)
        if entity is CertInAdvisory:
            return _ExecRes(self.advisories)
        if entity is IntelligenceSource:
            return _ExecRes(self.sources)
        if entity is MitreMapping:
            return _ExecRes(self.mitre)
        if entity is ThreatReport:
            return _ExecRes(self.reports)
        if entity is HuntCase:
            return _ExecRes(self.hunts)
        if entity is AIAssistantRun:
            return _ExecRes(self.ai_runs)
        if entity is Vulnerability:
            return _ExecRes(self.vulns)
        if entity is NotificationRule:
            rows = list(self.rules)
            if strs:
                rows = [r for r in rows if r.name in strs]
            return _ExecRes(rows)
        if entity is Notification:
            rows = list(self.notifications)
            if len(uuids) >= 2:
                rows = [r for r in rows if r.id in uuids]
            return _ExecRes(rows)
        return _ExecRes([])


def _build_client(db: _InMemoryDB, *, role: str) -> tuple[TestClient, UUID, UUID]:
    oid, uid = uuid4(), uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        password_hash="x",
        role=role,
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash="h",
        csrf_token_hash=hash_token_sha256("csrf-ok"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: db
    return TestClient(app), oid, uid


def test_analytics_overview_and_csv_formula_neutralization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryDB()
    now = datetime.now(UTC)
    org_id = uuid4()
    db.iocs.append(
        IOC(
            id=uuid4(),
            organization_id=org_id,
            ioc_type="ipv4",
            raw_value="198.51.100.1",
            normalized_value="198.51.100.1",
            defanged_value="198[.]51[.]100[.]1",
            source_name="Sensor",
            severity="high",
            created_at=now,
        )
    )
    db.sources.append(
        IntelligenceSource(
            id=uuid4(),
            organization_id=org_id,
            name="CERT-In",
            url="https://www.cert-in.org.in/",
            reliability_tier="A_completely_reliable",
        )
    )
    db.mitre.append(
        MitreMapping(
            id=uuid4(),
            organization_id=org_id,
            technique_id="T1059",
            entity_type="ioc",
            source_name="CERT-In",
            evidence_summary="Script exec",
        )
    )
    overview = build_analytics_overview(db, org_id=org_id, window_days=30, now=now)  # type: ignore[arg-type]
    assert overview["source_reliability_distribution"]["A"] == 1
    assert overview["top_mitre_techniques"] == [{"technique_id": "T1059", "count": 1}]
    assert overview["ioc_by_type_and_severity"]["ipv4"]["high"] == 1
    assert len(overview["daily_intake_trend"]) == 1

    # CSV formula injection guard
    assert neutralize_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert neutralize_csv_cell("+1+1").startswith("'")

    client, _, _ = _build_client(db, role="viewer")
    monkeypatch.setattr(analytics_router, "set_tenant_context", lambda *_a, **_kw: None)
    resp = client.get("/api/v1/analytics/export.csv?window_days=30")
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    assert "T1059" in resp.text


def test_notification_rules_evaluate_idempotency_webhook_hmac_and_rbac(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryDB()
    org_id, user_id = uuid4(), uuid4()

    # SSRF rejection on webhook URL
    with pytest.raises(ValueError):
        notif_service.validate_webhook_url("http://insecure.example.org/hook")
    with pytest.raises(ValueError):
        notif_service.validate_webhook_url("https://127.0.0.1/hook")

    # Raw secret rejected
    with pytest.raises(ValueError):
        NotificationRuleCreateRequest(
            name="Bad",
            event_type="kev_vuln",
            channel="webhook_env",
            webhook_url="https://hooks.example.org/cti",
            secret_env_var_name="sk-raw-secret-123456",
        )

    db.vulns.append(
        Vulnerability(
            id=uuid4(),
            organization_id=org_id,
            cve_id="CVE-2026-9999",
            title="KEV Zero Day",
            severity="critical",
            is_kev=True,
            source_name="CISA KEV",
        )
    )
    monkeypatch.setenv("NOTIF_HMAC_SECRET", "hmac-test-key-xyz")
    captured_sigs: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sig = request.headers.get("X-THREATNEX-Signature", "")
        assert sig.startswith("sha256=")
        captured_sigs.append(sig)
        return httpx.Response(200, text="ok")

    rule = notif_service.create_notification_rule(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=NotificationRuleCreateRequest(
            name="KEV Webhook",
            event_type="kev_vuln",
            min_severity="high",
            channel="webhook_env",
            webhook_url="https://hooks.example.org/cti",
            secret_env_var_name="NOTIF_HMAC_SECRET",
            is_enabled=True,
        ),
    )
    rules_eval, created, sent, failed = notif_service.evaluate_notification_rules(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        transport=httpx.MockTransport(handler),
    )
    assert (rules_eval, created, sent, failed) == (1, 1, 1, 0)
    assert len(captured_sigs) == 1
    assert "hmac-test-key-xyz" not in str(db.audits)

    # Re-run is idempotent (0 duplicates created)
    _, created2, _, _ = notif_service.evaluate_notification_rules(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        transport=httpx.MockTransport(handler),
    )
    assert created2 == 0
    assert rule.id is not None

    # Mark read
    notif = db.notifications[0]
    read_row = notif_service.mark_notification_read(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        notification_id=notif.id,
    )
    assert read_row.delivery_status == "in_app_read"

    # RBAC & CSRF checks
    monkeypatch.setattr(notif_router, "set_tenant_context", lambda *_a, **_kw: None)
    analyst_client, _, _ = _build_client(db, role="analyst")
    assert (
        analyst_client.post(
            "/api/v1/notifications/rules",
            json={"name": "NoAdmin", "event_type": "kev_vuln"},
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 403
    )
    assert analyst_client.post("/api/v1/notifications/evaluate").status_code == 403


def test_export_analytics_txt_rbac_tenant_and_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    org_id = uuid4()
    other_org_id = uuid4()
    now = datetime.now(UTC)

    db = _InMemoryDB()
    db.intel = [
        IntelligenceItem(
            id=uuid4(),
            organization_id=org_id,
            source_id=uuid4(),
            source_name_snapshot="CERT-In",
            canonical_url="https://example.org/a",
            title="Org Alert",
            content_hash="a" * 64,
            collected_at=now,
        ),
        IntelligenceItem(
            id=uuid4(),
            organization_id=other_org_id,
            source_id=uuid4(),
            source_name_snapshot="Other Org",
            canonical_url="https://example.org/b",
            title="Secret Other Tenant Alert",
            content_hash="b" * 64,
            collected_at=now,
        ),
    ]

    user = User(
        id=uuid4(),
        organization_id=org_id,
        email="analyst@example.local",
        display_name="Analyst",
        role="analyst",
        password_hash="x",
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=org_id,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("csrf"),
        expires_at=now + timedelta(hours=1),
    )

    bound_orgs: list[UUID] = []
    monkeypatch.setattr(
        analytics_router,
        "set_tenant_context",
        lambda _db, oid, **_kw: bound_orgs.append(oid),
    )

    settings = Settings(env="test")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_auth_db_session] = lambda: db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)

    client = TestClient(app)
    resp = client.get("/api/v1/analytics/export.txt?window_days=999")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain; charset=utf-8")
    assert (
        resp.headers["content-disposition"] == 'attachment; filename="threatnex-analytics-30d.txt"'
    )
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert "THREATNEX Analytics Summary (30 days)" in resp.text
    assert bound_orgs == [org_id]

    no_org_user = User(
        id=uuid4(),
        organization_id=None,
        email="noorg@example.local",
        display_name="NoOrg",
        role="viewer",
        password_hash="x",
        is_active=True,
    )
    app.dependency_overrides[get_current_session] = lambda: (sess, no_org_user)
    resp_403 = client.get("/api/v1/analytics/export.txt")
    assert resp_403.status_code == 403


def test_analytics_root_null_safe_and_sqlalchemy_error_masked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from sqlalchemy.exc import OperationalError

    db = _InMemoryDB()
    # Inject rows with empty/None fields to ensure zero 500s on aggregation
    db.iocs.append(SimpleNamespace(ioc_type=None, severity="", created_at=None))  # type: ignore[arg-type]
    db.sources.append(SimpleNamespace(reliability_tier=""))  # type: ignore[arg-type]
    db.mitre.append(SimpleNamespace(technique_id=None))  # type: ignore[arg-type]
    db.reports.append(SimpleNamespace(workflow_status=None))  # type: ignore[arg-type]
    db.hunts.append(SimpleNamespace(status=None))  # type: ignore[arg-type]
    db.ai_runs.append(SimpleNamespace(review_status=None))  # type: ignore[arg-type]

    monkeypatch.setattr(analytics_router, "set_tenant_context", lambda *_a, **_kw: None)
    client, _oid, _uid = _build_client(db, role="analyst")

    resp = client.get("/api/v1/analytics")
    assert resp.status_code == 200
    body = resp.json()
    assert body["source_reliability_distribution"]["F"] == 1
    assert body["ioc_by_type_and_severity"]["unknown"]["unknown"] == 1
    assert body["top_mitre_techniques"][0]["technique_id"] == "UNKNOWN"

    # Simulate SQLAlchemyError and verify zero SQL/traceback leakage
    class _BrokenDB:
        def execute(self, *_a: Any, **_kw: Any) -> Any:
            raise OperationalError("SELECT * FROM secret_table", {}, Exception("db secret"))

    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    uid, oid = uuid4(), uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email="analyst@threatnex.local",
        display_name="Analyst",
        password_hash="x",
        role="analyst",
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash="h2",
        csrf_token_hash=hash_token_sha256("csrf-ok"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: _BrokenDB()

    broken_client = TestClient(app, raise_server_exceptions=False)
    for path in (
        "/api/v1/analytics",
        "/api/v1/analytics/overview",
        "/api/v1/analytics/export.csv",
        "/api/v1/analytics/export.txt",
    ):
        res = broken_client.get(path)
        assert res.status_code == 200
        assert "secret_table" not in res.text
        assert "db secret" not in res.text
        assert "Traceback" not in res.text
