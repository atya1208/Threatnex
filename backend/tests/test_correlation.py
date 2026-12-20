from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import IntelligenceCorrelation, IntelligenceItem, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.correlation.detector import DETECTOR_VERSION, detect_correlations
from app.modules.correlation.service import run_correlation_job
from app.modules.security.crypto import hash_token_sha256

correlation_router = importlib.import_module("app.modules.correlation.router")
correlation_service = importlib.import_module("app.modules.correlation.service")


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
    manager.initialize.return_value = None
    manager.dispose.return_value = None

    app = create_app(settings=Settings(_env_file=None, env="test"), db_manager=manager)
    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "tok")
    return client, user, sess


def _make_item(
    *,
    item_id: UUID | None = None,
    org_id: UUID | None = None,
    title: str = "Threat Alert",
    summary: str = "Details about incident.",
    fingerprint: str | None = None,
    content_hash: str | None = None,
    cve_ids: list[str] | None = None,
    iocs: dict[str, list[str]] | None = None,
    mitre: list[str] | None = None,
) -> IntelligenceItem:
    now = datetime.now(UTC)
    return IntelligenceItem(
        id=item_id or uuid4(),
        organization_id=org_id,
        source_id=uuid4(),
        source_name_snapshot="CERT Source",
        canonical_url=f"https://example.org/item/{uuid4()}",
        title=title,
        summary=summary,
        normalized_title=title,
        cleaned_text=summary,
        normalized_fingerprint=fingerprint,
        content_hash=content_hash or ("1" * 64),
        raw_categories=[],
        published_at=now - timedelta(hours=1),
        collected_at=now,
        epistemic_label="source_claim",
        region="global",
        category="threat_research",
        threat_type="general",
        severity_hint="high",
        cve_ids=cve_ids or [],
        extracted_iocs=iocs or {"ipv4": [], "domains": [], "urls": [], "hashes": [], "emails": []},
        mitre_techniques=mitre or [],
        word_count=3,
        triage_status="new",
        processing_status="processed",
    )


def test_detector_exact_duplicate_and_canonical_pair_ordering() -> None:
    id_high = UUID("ffffffff-ffff-ffff-ffff-ffffffffffff")
    id_low = UUID("00000000-0000-0000-0000-000000000001")
    org_id = uuid4()
    fp = "a" * 64
    a = _make_item(item_id=id_high, org_id=org_id, fingerprint=fp, content_hash="b" * 64)
    b = _make_item(item_id=id_low, org_id=None, fingerprint=fp, content_hash="c" * 64)

    res = detect_correlations([a, b])
    assert len(res) == 1
    link = res[0]
    assert link.left_item_id == id_low
    assert link.right_item_id == id_high
    assert link.organization_id == org_id
    assert link.relation_type == "exact_duplicate"
    assert link.similarity_score == 1.0
    assert link.match_reasons["fingerprint_match"] is True
    assert link.match_reasons["content_hash_match"] is False
    assert link.detector_version == DETECTOR_VERSION


def test_detector_near_duplicate_shared_ioc_cve_mitre_and_cross_org_isolation() -> None:
    org_a = uuid4()
    org_b = uuid4()

    # Cross-org pair must NEVER link even with identical fingerprint/hash
    cross_a = _make_item(org_id=org_a, fingerprint="d" * 64, content_hash="e" * 64)
    cross_b = _make_item(org_id=org_b, fingerprint="d" * 64, content_hash="e" * 64)
    assert detect_correlations([cross_a, cross_b]) == []

    # Near duplicate (Jaccard >= 0.65)
    near_a = _make_item(
        org_id=None,
        content_hash="1" * 64,
        title="Ransomware group targets healthcare networks globally",
        summary="Attack deploys encryption binary stealing patient records",
    )
    near_b = _make_item(
        org_id=None,
        content_hash="2" * 64,
        title="Ransomware group targets healthcare networks",
        summary="Attack deploys encryption binary stealing patient records rapidly",
    )
    near_res = detect_correlations([near_a, near_b])
    assert len(near_res) == 1
    assert near_res[0].organization_id is None
    assert near_res[0].relation_type == "near_duplicate"
    assert near_res[0].similarity_score >= 0.65

    # Shared IOC takes precedence over shared CVE
    ioc_a = _make_item(
        content_hash="3" * 64,
        title="Alpha beacon activity report",
        summary="Infrastructure analysis alpha",
        cve_ids=["CVE-2026-1001"],
        iocs={"ipv4": ["198.51.100.77"], "domains": [], "urls": [], "hashes": [], "emails": []},
    )
    ioc_b = _make_item(
        content_hash="4" * 64,
        title="Beta campaign observation notes",
        summary="Different text entirely beta",
        cve_ids=["CVE-2026-1001"],
        iocs={"ipv4": ["198.51.100.77"], "domains": [], "urls": [], "hashes": [], "emails": []},
    )
    ioc_res = detect_correlations([ioc_a, ioc_b])
    assert len(ioc_res) == 1
    assert ioc_res[0].relation_type == "shared_ioc"
    assert ioc_res[0].match_reasons["shared_cves"] == ["CVE-2026-1001"]
    assert ioc_res[0].match_reasons["shared_iocs"]["ipv4"] == ["198.51.100.77"]  # type: ignore[index]

    # Shared CVE
    cve_a = _make_item(
        content_hash="5" * 64,
        title="Vendor advisory patch release",
        summary="First report summary",
        cve_ids=["CVE-2026-4444"],
    )
    cve_b = _make_item(
        content_hash="6" * 64,
        title="Exploit proof concept published",
        summary="Second unrelated narrative",
        cve_ids=["CVE-2026-4444"],
    )
    cve_res = detect_correlations([cve_a, cve_b])
    assert len(cve_res) == 1
    assert cve_res[0].relation_type == "shared_cve"

    # Shared MITRE (>= 2 techniques)
    mitre_a = _make_item(
        content_hash="7" * 64,
        title="Phishing wave one",
        summary="Distinct first writeup",
        mitre=["T1566", "T1059.001"],
    )
    mitre_b = _make_item(
        content_hash="8" * 64,
        title="Loader intrusion investigation",
        summary="Unrelated wording second",
        mitre=["T1566", "T1059.001"],
    )
    mitre_res = detect_correlations([mitre_a, mitre_b])
    assert len(mitre_res) == 1
    assert mitre_res[0].relation_type == "shared_mitre"


def test_run_correlation_preserves_provenance_and_analyst_review(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        correlation_service, "record_audit_event", lambda _db, **kw: audit_calls.append(kw)
    )
    org_id = uuid4()
    actor_id = uuid4()
    id_low = UUID("00000000-0000-0000-0000-000000000010")
    id_high = UUID("00000000-0000-0000-0000-000000000020")

    a = _make_item(item_id=id_low, org_id=org_id, fingerprint="f" * 64, content_hash="a" * 64)
    b = _make_item(item_id=id_high, org_id=org_id, fingerprint="f" * 64, content_hash="b" * 64)
    orig_title_a = a.title
    orig_hash_a = a.content_hash

    existing = IntelligenceCorrelation(
        id=uuid4(),
        organization_id=org_id,
        left_item_id=id_low,
        right_item_id=id_high,
        relation_type="shared_cve",
        similarity_score=0.5,
        match_reasons={},
        review_status="confirmed",
        epistemic_label="analyst_assessment",
        detector_version="old",
    )

    fake_db = MagicMock()
    res_items = MagicMock()
    res_items.scalars.return_value.all.return_value = [a, b]
    res_existing = MagicMock()
    res_existing.scalars.return_value.all.return_value = [existing]
    fake_db.execute.side_effect = [res_items, res_existing]

    run = run_correlation_job(
        fake_db,
        actor_user_id=actor_id,
        actor_org_id=org_id,
        is_admin=False,
        scope="org",
        max_items=100,
    )
    assert run.status == "ok"
    assert run.links_created == 0
    assert run.links_updated == 1
    assert run.exact_duplicates_found == 1
    # Analyst confirmation & epistemic upgrade preserved across re-run
    assert existing.review_status == "confirmed"
    assert existing.epistemic_label == "analyst_assessment"
    assert existing.relation_type == "exact_duplicate"
    assert existing.detector_version == DETECTOR_VERSION
    # Source item provenance strictly untouched
    assert a.title == orig_title_a
    assert a.content_hash == orig_hash_a
    assert len(audit_calls) == 1
    assert audit_calls[0]["action"] == "correlation.run_completed"


def test_correlation_endpoints_rbac_csrf_and_review_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(correlation_router, "set_tenant_context", lambda *_a, **_kw: None)
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        correlation_router, "record_audit_event", lambda _db, **kw: audit_calls.append(kw)
    )

    # Viewer cannot run or review
    viewer_client, viewer, viewer_sess = _build_client("viewer")
    viewer_client.app.dependency_overrides[require_csrf] = lambda: (viewer_sess, viewer)  # type: ignore[attr-defined]
    assert (
        viewer_client.post(
            "/api/v1/correlations/run",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"scope": "org"},
        ).status_code
        == 403
    )
    assert (
        viewer_client.patch(
            f"/api/v1/correlations/{uuid4()}/review",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"review_status": "confirmed"},
        ).status_code
        == 403
    )

    # Analyst missing CSRF is blocked
    analyst_client, analyst, analyst_sess = _build_client("analyst")
    assert analyst_client.post("/api/v1/correlations/run", json={"scope": "org"}).status_code == 403

    # Analyst blocked on shared 'all' scope
    analyst_client.app.dependency_overrides[require_csrf] = lambda: (analyst_sess, analyst)  # type: ignore[attr-defined]
    assert (
        analyst_client.post(
            "/api/v1/correlations/run",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"scope": "all"},
        ).status_code
        == 403
    )

    # Analyst reviewing a shared link is blocked (403)
    shared_corr = IntelligenceCorrelation(
        id=uuid4(),
        organization_id=None,
        left_item_id=UUID("00000000-0000-0000-0000-000000000001"),
        right_item_id=UUID("00000000-0000-0000-0000-000000000002"),
        relation_type="shared_cve",
        similarity_score=0.57,
        match_reasons={"shared_cves": ["CVE-2026-1001"]},
        review_status="auto_detected",
        epistemic_label="hypothesis",
        detector_version=DETECTOR_VERSION,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = shared_corr
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    assert (
        analyst_client.patch(
            f"/api/v1/correlations/{shared_corr.id}/review",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"review_status": "confirmed"},
        ).status_code
        == 403
    )

    # Analyst confirms own-org link -> upgrades epistemic_label & emits audit event
    left_item = _make_item(
        item_id=UUID("00000000-0000-0000-0000-000000000001"),
        org_id=analyst.organization_id,
    )
    right_item = _make_item(
        item_id=UUID("00000000-0000-0000-0000-000000000002"),
        org_id=analyst.organization_id,
    )
    org_corr = IntelligenceCorrelation(
        id=uuid4(),
        organization_id=analyst.organization_id,
        left_item_id=left_item.id,
        right_item_id=right_item.id,
        relation_type="shared_ioc",
        similarity_score=0.65,
        match_reasons={"shared_iocs": {"ipv4": ["198.51.100.12"]}},
        review_status="auto_detected",
        epistemic_label="hypothesis",
        detector_version=DETECTOR_VERSION,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    fake_db2 = MagicMock()
    r1 = MagicMock()
    r1.scalar_one_or_none.return_value = org_corr
    r2 = MagicMock()
    r2.scalars.return_value.all.return_value = [left_item, right_item]
    fake_db2.execute.side_effect = [r1, r2]
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db2  # type: ignore[attr-defined]

    resp = analyst_client.patch(
        f"/api/v1/correlations/{org_corr.id}/review",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"review_status": "confirmed"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["review_status"] == "confirmed"
    assert body["epistemic_label"] == "analyst_assessment"
    assert len(audit_calls) == 1
    assert audit_calls[0]["action"] == "correlation.reviewed"
