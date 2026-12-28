from __future__ import annotations

import hashlib
import importlib
import io
import zipfile
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from docx import Document
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseHealthResult, DatabaseManager
from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    MalwareFamily,
    ReportEvidenceLink,
    ThreatActor,
    ThreatReport,
    User,
    UserSession,
    Vulnerability,
)
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.reports.autopopulate import NOT_ESTABLISHED, assemble_from_context
from app.modules.reports.exporters import (
    export_report_docx,
    export_report_html,
    export_report_pdf,
)
from app.modules.reports.schemas import (
    ReportEvidenceCreateRequest,
    ReportForkRequest,
    ReportUpdateRequest,
    ReportWorkflowRequest,
)
from app.modules.reports.service import (
    add_evidence_link,
    fork_report,
    generate_export,
    transition_workflow,
    update_report,
)
from app.modules.reports.templates import REPORT_TEMPLATES, get_template
from app.modules.security.crypto import hash_token_sha256

rep_router = importlib.import_module("app.modules.reports.router")
rep_service = importlib.import_module("app.modules.reports.service")


def _build_client(role: str) -> tuple[TestClient, User, UserSession]:
    org_id = uuid4()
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
        latency_ms=3.0,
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


def test_all_16_templates_exposed_via_api() -> None:
    assert len(REPORT_TEMPLATES) == 21
    client, _, _ = _build_client("viewer")
    resp = client.get("/api/v1/reports/templates")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 21
    keys = {item["key"] for item in data}
    assert {
        "apt_assessment",
        "plain_english_cti_briefing",
        "malware_analysis",
        "ransomware_intelligence",
        "phishing_fraud_campaign",
        "vulnerability_exploitation",
        "ioc_infrastructure",
        "threat_actor_profile",
        "cyber_threat_landscape",
        "incident_analysis",
        "threat_campaign_correlation",
        "security_advisory_certin",
        "threat_hunting_detection",
        "daily_weekly_brief",
        "data_breach_assessment",
        "identity_threat_assessment",
        "cloud_threat_assessment",
        "daily_threat_brief",
        "incident_support_report",
        "india_advisory_digest",
        "vulnerability_impact_report",
    } == keys


def test_autopopulate_across_entities_preserves_not_established() -> None:
    org_id = uuid4()
    now = datetime.now(UTC)

    class _Exec:
        def __init__(self, scalar: object = None, rows: list[object] | None = None) -> None:
            self._scalar = scalar
            self._rows = rows or []

        def scalar_one_or_none(self) -> object:
            return self._scalar

        def scalars(self) -> _Exec:
            return self

        def all(self) -> list[object]:
            return self._rows

    # IOC with no enrichment and no risk assessment -> Not Established
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="203.0.113.10",
        normalized_value="203.0.113.10",
        defanged_value="203[.]0[.]113[.]10",
        source_name="Sensor",
        status="new",
        severity="unknown",
        confidence=50,
        epistemic_label="source_claim",
        network_scope="documentation",
        is_routable=False,
        sighting_count=1,
        created_at=now,
    )
    db_ioc = MagicMock()
    db_ioc.execute.side_effect = [_Exec(scalar=ioc), _Exec(rows=[]), _Exec(scalar=None)]
    tpl_ioc = get_template("ioc_infrastructure")
    assert tpl_ioc is not None
    title, secs, ev = assemble_from_context(
        db_ioc,
        org_id=org_id,
        template=tpl_ioc,
        context_type="ioc",
        context_id=ioc.id,
        fallback_title=None,
    )
    assert "203[.]0[.]113[.]10" in title
    assert ev[0]["defanged_indicator_snapshot"] == "203[.]0[.]113[.]10"
    assert any(s["body"] == NOT_ESTABLISHED for s in secs if s["key"] == "enrichment")
    assert any(s["body"] == NOT_ESTABLISHED for s in secs if s["key"] == "risk_rationale")

    # Vulnerability without CVSS or published_at -> Not Established
    vuln = Vulnerability(
        id=uuid4(),
        organization_id=org_id,
        cve_id="CVE-2026-7777",
        title="Unscored CVE",
        severity="unknown",
        cvss_score=None,
        published_at=None,
        exploitation_status="unknown",
        is_kev=False,
        remediation_status="unknown",
        source_name="NVD",
        confidence=50,
        epistemic_label="source_claim",
        created_at=now,
    )
    db_v = MagicMock()
    db_v.execute.return_value = _Exec(scalar=vuln)
    tpl_v = get_template("vulnerability_exploitation")
    assert tpl_v is not None
    _, v_secs, _ = assemble_from_context(
        db_v,
        org_id=org_id,
        template=tpl_v,
        context_type="vulnerability",
        context_id=vuln.id,
        fallback_title=None,
    )
    exec_body = str(next(s["body"] for s in v_secs if s["key"] == "exec_summary"))
    assert NOT_ESTABLISHED in exec_body

    # Actor, Malware, Campaign, CERT-In
    for ctx_type, obj, tpl_key in [
        (
            "threat_actor",
            ThreatActor(
                id=uuid4(),
                organization_id=org_id,
                name="APT-Test",
                slug="apt-test",
                actor_type="unknown",
                activity_status="unknown",
                primary_motivation="unknown",
                attribution_confidence=40,
                epistemic_label="hypothesis",
                created_at=now,
            ),
            "threat_actor_profile",
        ),
        (
            "malware",
            MalwareFamily(
                id=uuid4(),
                organization_id=org_id,
                name="MalTest",
                slug="maltest",
                malware_type="loader",
                activity_status="active",
                confidence=60,
                epistemic_label="source_claim",
                created_at=now,
            ),
            "malware_analysis",
        ),
        (
            "campaign",
            Campaign(
                id=uuid4(),
                organization_id=org_id,
                name="OpTest",
                slug="optest",
                campaign_type="espionage",
                status="suspected",
                confidence=55,
                epistemic_label="analyst_assessment",
                created_at=now,
            ),
            "apt_assessment",
        ),
        (
            "certin_advisory",
            CertInAdvisory(
                id=uuid4(),
                organization_id=None,
                advisory_id="CIVN-2026-0099",
                advisory_type="vulnerability_note",
                severity="high",
                title="Test Adv",
                original_url="https://www.cert-in.org.in/example",
                epistemic_label="source_claim",
                collected_at=now,
            ),
            "security_advisory_certin",
        ),
    ]:
        db_x = MagicMock()
        db_x.execute.return_value = _Exec(scalar=obj)
        tpl = get_template(tpl_key)
        assert tpl is not None
        _, _, evs = assemble_from_context(
            db_x,
            org_id=org_id,
            template=tpl,
            context_type=ctx_type,
            context_id=obj.id,  # type: ignore[attr-defined]
            fallback_title=None,
        )
        assert len(evs) == 1
        assert evs[0]["citation_key"] == "E-01"


def test_workflow_immutability_fork_and_ssrf_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(rep_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw))
    org_id = uuid4()
    user_id = uuid4()
    now = datetime.now(UTC)

    report = ThreatReport(
        id=uuid4(),
        organization_id=org_id,
        report_number="TNX-RPT-2026-0001",
        template_key="daily_weekly_brief",
        title="Weekly Brief",
        workflow_status="draft",
        version_number=1,
        classification="tlp_amber",
        confidence=60,
        epistemic_label="analyst_assessment",
        source_context_type="blank",
        sections=[{"id": "s1", "key": "exec", "heading": "Summary", "body": "Hello", "order": 0}],
        detection_artifacts=[],
        visuals_config={"style": "monochrome_print"},
        created_at=now,
        updated_at=now,
    )

    fake_db = MagicMock()
    # SSRF external URL blocked
    fake_db.execute.return_value.scalars.return_value.all.return_value = []
    with pytest.raises(HTTPException) as ssrf_exc:
        add_evidence_link(
            fake_db,
            report=report,
            actor_user_id=user_id,
            payload=ReportEvidenceCreateRequest(
                entity_type="external_reference",
                title_snapshot="Bad URL",
                source_name_snapshot="Internal",
                reference_url_snapshot="http://127.0.0.1/secret",
            ),
        )
    assert ssrf_exc.value.status_code == 422

    # draft -> reviewed -> approved
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    transition_workflow(
        fake_db,
        report=report,
        actor_user_id=user_id,
        actor_role="analyst",
        payload=ReportWorkflowRequest(target_status="reviewed", review_notes="Checked"),
    )
    assert report.workflow_status == "reviewed"

    # Analyst cannot approve without review_notes
    with pytest.raises(HTTPException) as note_exc:
        transition_workflow(
            fake_db,
            report=report,
            actor_user_id=user_id,
            actor_role="analyst",
            payload=ReportWorkflowRequest(target_status="approved"),
        )
    assert note_exc.value.status_code == 403

    transition_workflow(
        fake_db,
        report=report,
        actor_user_id=user_id,
        actor_role="analyst",
        payload=ReportWorkflowRequest(target_status="approved", review_notes="Final sign-off"),
    )
    assert report.workflow_status == "approved"

    # Editing approved report raises 409 Conflict
    with pytest.raises(HTTPException) as lock_exc:
        update_report(
            fake_db,
            report=report,
            actor_user_id=user_id,
            payload=ReportUpdateRequest(title="Mutate Attempt"),
        )
    assert lock_exc.value.status_code == 409

    # Fork creates v2 draft while keeping v1 approved intact
    fake_db.execute.return_value.scalar_one.return_value = 1
    fake_db.execute.return_value.scalars.return_value.all.return_value = []
    forked = fork_report(
        fake_db,
        report=report,
        actor_user_id=user_id,
        payload=ReportForkRequest(change_summary="Update IOC list"),
    )
    assert forked.version_number == 2
    assert forked.workflow_status == "draft"
    assert forked.parent_report_id == report.id
    assert report.workflow_status == "approved"
    assert {c["action"] for c in audit_calls} >= {
        "report.reviewed",
        "report.approved",
        "report.forked",
    }


def test_exporters_docx_pdf_html_and_rbac(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rep_service, "record_audit_event", lambda *_a, **_kw: None)
    now = datetime.now(UTC)
    report_dict: dict[str, object] = {
        "report_number": "TNX-RPT-2026-0005",
        "version_number": 1,
        "template_key": "ioc_infrastructure",
        "title": "Test <script>alert(1)</script> Brief",
        "workflow_status": "approved",
        "classification": "tlp_green",
        "confidence": 70,
        "sections": [
            {
                "id": "s1",
                "key": "exec_summary",
                "heading": "Executive Summary",
                "body": "Body with <script>xss()</script> safely escaped.",
                "epistemic_label": "analyst_assessment",
                "enabled": True,
                "order": 0,
            }
        ],
        "detection_artifacts": [
            {
                "id": "a1",
                "artifact_type": "sigma",
                "title": "Suspicious Beacon",
                "rule_body": "title: Test\ncondition: selection",
            }
        ],
        "visuals_config": {"style": "monochrome_print", "show_process_flow": True},
        "evidence_links": [
            {
                "citation_key": "E-01",
                "entity_type": "ioc",
                "title_snapshot": "IPV4: 198[.]51[.]100[.]5",
                "source_name_snapshot": "Sensor",
                "defanged_indicator_snapshot": "198[.]51[.]100[.]5",
                "observed_at_snapshot": now.isoformat(),
                "epistemic_label": "observed_fact",
            }
        ],
    }

    # DOCX verification: unlocked, editable, left-aligned PAGE/NUMPAGES footer
    docx_bytes = export_report_docx(report_dict, visual_style="monochrome_print")
    doc = Document(io.BytesIO(docx_bytes))
    full_text = "\n".join(p.text for p in doc.paragraphs)
    assert "Executive Summary" in full_text
    assert "Suspicious Beacon" in full_text
    with zipfile.ZipFile(io.BytesIO(docx_bytes)) as zf:
        settings_xml = zf.read("word/settings.xml").decode("utf-8")
        assert "documentProtection" not in settings_xml
        footer_xml = zf.read("word/footer1.xml").decode("utf-8")
        assert "PAGE" in footer_xml and "NUMPAGES" in footer_xml
    assert doc.sections[0].footer.paragraphs[0].alignment == 0  # LEFT

    # PDF verification: valid %PDF- magic bytes
    pdf_bytes = export_report_pdf(report_dict, visual_style="color_ops")
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000

    # HTML verification: strictly escaped
    html_bytes = export_report_html(report_dict, visual_style="monochrome_print")
    html_txt = html_bytes.decode("utf-8")
    assert "<script>" not in html_txt
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_txt
    assert "198[.]51[.]100[.]5" in html_txt

    # Viewer forbidden from exporting draft, allowed on approved
    draft_rpt = ThreatReport(
        id=uuid4(),
        organization_id=uuid4(),
        report_number="TNX-RPT-2026-0006",
        template_key="daily_weekly_brief",
        title="Draft Report",
        workflow_status="draft",
        version_number=1,
        classification="tlp_amber",
        confidence=50,
        epistemic_label="analyst_assessment",
        source_context_type="blank",
        sections=[],
        detection_artifacts=[],
        visuals_config={},
        created_at=now,
        updated_at=now,
    )
    with pytest.raises(HTTPException) as viewer_exc:
        generate_export(
            MagicMock(),
            report=draft_rpt,
            evidence_rows=[],
            actor_user_id=uuid4(),
            actor_role="viewer",
            export_format="pdf",
            visual_style="monochrome_print",
        )
    assert viewer_exc.value.status_code == 403

    draft_rpt.workflow_status = "approved"
    ev = ReportEvidenceLink(
        id=uuid4(),
        organization_id=draft_rpt.organization_id,
        report_id=draft_rpt.id,
        citation_key="E-01",
        entity_type="ioc",
        title_snapshot="IOC",
        source_name_snapshot="Sensor",
        defanged_indicator_snapshot="198[.]51[.]100[.]5",
        collected_at_snapshot=now,
        epistemic_label="observed_fact",
        confidence=80,
        created_at=now,
    )
    content, fname, _, job = generate_export(
        MagicMock(),
        report=draft_rpt,
        evidence_rows=[ev],
        actor_user_id=uuid4(),
        actor_role="viewer",
        export_format="html",
        visual_style="monochrome_print",
    )
    assert fname.endswith(".html")
    assert job.sha256_checksum == hashlib.sha256(content).hexdigest()


def test_reports_router_rbac_and_csrf(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rep_router, "set_tenant_context", lambda *_a, **_kw: None)
    viewer, _, _ = _build_client("viewer")
    assert (
        viewer.post("/api/v1/reports", json={"template_key": "daily_weekly_brief"}).status_code
        == 403
    )

    analyst, user, sess = _build_client("analyst")
    assert (
        analyst.post("/api/v1/reports", json={"template_key": "daily_weekly_brief"}).status_code
        == 403
    )

    analyst.app.dependency_overrides[require_csrf] = lambda: (sess, user)  # type: ignore[attr-defined]
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    analyst.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    assert (
        analyst.get(
            f"/api/v1/reports/{uuid4()}",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 404
    )
