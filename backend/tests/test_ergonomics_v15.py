from __future__ import annotations

import io
import zipfile
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

import app.main  # noqa: F401
from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    AuditLog,
    OrgAsset,
    ReportEvidenceLink,
    ThreatReport,
    User,
    UserSession,
)
from app.main import create_app
from app.modules.assets import router as assets_router
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.reports import router as reports_router
from app.modules.reports.briefing_export import (
    render_defanged_watchlist_csv,
    render_linear_bw_kill_chain_svg,
    sanitize_csv_cell,
)
from app.modules.security.crypto import hash_token_sha256


class _ScalarResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)


class _ExecResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> _ScalarResult:
        return _ScalarResult(self._rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None


class _V15MemoryDB:
    def __init__(self) -> None:
        self.reports: list[ThreatReport] = []
        self.ev_links: list[ReportEvidenceLink] = []
        self.assets: list[OrgAsset] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if isinstance(obj, AuditLog):
            self.audits.append(obj)

    def commit(self) -> None:
        return None

    def flush(self) -> None:
        return None

    def execute(self, stmt: Any) -> _ExecResult:
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        if entity is ThreatReport:
            return _ExecResult(list(self.reports))
        if entity is ReportEvidenceLink:
            return _ExecResult(list(self.ev_links))
        if entity is OrgAsset:
            return _ExecResult(list(self.assets))
        return _ExecResult([])


def _build_client(db: _V15MemoryDB, *, org_id: UUID, role: str) -> tuple[TestClient, UUID]:
    uid = uuid4()
    user = User(
        id=uid,
        organization_id=org_id,
        email=f"{role}@threatnex.example",
        password_hash="x",
        display_name=role.title(),
        role=role,
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=org_id,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("csrf-v15"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(
        app_env="testing",
        database_url="postgresql+psycopg://user:pass@localhost:5432/threatnex",
    )
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_auth_db_session] = lambda: db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    return TestClient(app), uid


def test_csv_formula_neutralization_and_defanging() -> None:
    assert sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    csv_out = render_defanged_watchlist_csv(
        [
            {
                "asset_code": "AST-01",
                "asset_type": "domain",
                "value": "=https://portal-verify.example/login",
                "criticality": "crown_jewel",
                "geo_tier": "P1_INDIA",
                "owner_team": "SOC",
            }
        ]
    )
    assert "'=hxxps://portal-verify[.]example/login" in csv_out
    assert "https://" not in csv_out


def test_linear_bw_kill_chain_svg_has_no_external_resource_links() -> None:
    svg = render_linear_bw_kill_chain_svg(
        title="India Phishing Campaign",
        steps=["1. Lure https://portal-verify.example", "2. Credential Post", "3. Triage"],
    )
    assert svg.startswith("<svg ")
    assert "href=\"http" not in svg.lower()
    assert "src=\"http" not in svg.lower()
    assert "url(http" not in svg.lower()
    assert "@import" not in svg.lower()
    assert "hxxps://portal-verify[.]example" in svg


def test_plain_english_docx_export_security_and_immutability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _V15MemoryDB()
    org_id = uuid4()
    hdrs = {CSRF_HEADER_NAME: "csrf-v15"}
    now = datetime.now(UTC)

    monkeypatch.setattr(reports_router, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(assets_router, "set_tenant_context", lambda *_a, **_kw: None)

    analyst, uid = _build_client(db, org_id=org_id, role="analyst")
    viewer, _ = _build_client(db, org_id=org_id, role="viewer")

    rpt = ThreatReport(
        id=uuid4(),
        organization_id=org_id,
        report_number="TNX-2026-015",
        template_key="executive_brief",
        title="India Sector Phishing Advisory",
        author_user_id=uid,
        classification="tlp_green",
        workflow_status="approved",
        sections=[
            {
                "enabled": True,
                "heading": "Executive Summary",
                "body": "Observed phishing lure https://portal-verify.example.",
            },
            {
                "enabled": True,
                "heading": "Intelligence Gaps",
                "body": "Victim-side proxy logs not yet confirmed.",
            },
        ],
        confidence=65,
        created_at=now,
        updated_at=now,
    )
    red_rpt = ThreatReport(
        id=uuid4(),
        organization_id=org_id,
        report_number="TNX-2026-RED",
        template_key="executive_brief",
        title="Restricted Report",
        author_user_id=uid,
        classification="tlp_red",
        workflow_status="draft",
        created_at=now,
        updated_at=now,
    )
    db.reports.append(rpt)
    db.ev_links.append(
        ReportEvidenceLink(
            id=uuid4(),
            organization_id=org_id,
            report_id=rpt.id,
            citation_key="S1",
            entity_type="ioc",
            title_snapshot="hxxp://portal-verify[.]example",
            source_name_snapshot="Internal Watchlist",
            confidence=70,
            epistemic_label="observed_fact",
        )
    )

    # Viewer and missing CSRF -> 403
    assert (
        viewer.post(
            f"/api/v1/reports/{rpt.id}/export-docx",
            json={"geo_tier": "P1_INDIA"},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        analyst.post(
            f"/api/v1/reports/{rpt.id}/export-docx",
            json={"geo_tier": "P1_INDIA"},
        ).status_code
        == 403
    )
    # include_red=true -> 403
    assert (
        analyst.post(
            f"/api/v1/reports/{rpt.id}/export-docx",
            json={"geo_tier": "P1_INDIA", "include_red": True},
            headers=hdrs,
        ).status_code
        == 403
    )

    # Valid export of approved report succeeds and does NOT mutate workflow_status.
    resp = analyst.post(
        f"/api/v1/reports/{rpt.id}/export-docx",
        json={"geo_tier": "P1_INDIA"},
        headers=hdrs,
    )
    assert resp.status_code == 200
    assert (
        resp.headers["content-type"]
        == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )
    assert "attachment;" in resp.headers["content-disposition"]
    assert rpt.workflow_status == "approved"

    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
        assert "documentProtection" not in doc_xml
        assert "hxxps://portal-verify[.]example" in doc_xml
        assert "P1_INDIA" in doc_xml
        assert "IP geolocation" in doc_xml
        assert "Intelligence Gaps" in doc_xml

    # TLP:RED report hard-blocked (403)
    db.reports = [red_rpt]
    assert (
        analyst.post(
            f"/api/v1/reports/{red_rpt.id}/export-docx",
            json={"geo_tier": "P1_INDIA"},
            headers=hdrs,
        ).status_code
        == 403
    )

    # Assets offline CSV export rejects viewer and missing CSRF, neutralizes formulas.
    db.assets.append(
        OrgAsset(
            id=uuid4(),
            organization_id=org_id,
            asset_code="AST-01",
            asset_type="domain",
            value="=evil.example",
            normalized_value="=evil.example",
            criticality="high",
            geo_tier="P1_INDIA",
            is_active=True,
        )
    )
    assert (
        viewer.post(
            "/api/v1/assets/export",
            json={"export_format": "csv"},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        analyst.post(
            "/api/v1/assets/export",
            json={"export_format": "csv"},
        ).status_code
        == 403
    )
    csv_resp = analyst.post(
        "/api/v1/assets/export",
        json={"export_format": "csv"},
        headers=hdrs,
    )
    assert csv_resp.status_code == 200
    assert "'=evil.example" in csv_resp.text
