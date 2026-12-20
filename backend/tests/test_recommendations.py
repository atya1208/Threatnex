from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    IntelligenceItem,
    IntelligenceSource,
    MalwareFamily,
    ThreatActor,
    TopicRecommendation,
    TopicRecommendationDecision,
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
from app.modules.recommendations.engine import _score_candidate, generate_candidates
from app.modules.recommendations.schemas import CATEGORY_TO_TEMPLATE
from app.modules.recommendations.service import (
    convert_to_hunt,
    convert_to_report,
    generate_and_persist,
    record_triage_decision,
)
from app.modules.reports.templates import get_template
from app.modules.security.crypto import hash_token_sha256

recs_router = importlib.import_module("app.modules.recommendations.router")
recs_service = importlib.import_module("app.modules.recommendations.service")


class _Res:
    def __init__(self, value: object = None, rows: list[object] | None = None) -> None:
        self._value = value
        self._rows = rows if rows is not None else []

    def scalar_one(self) -> object:
        return self._value

    def scalar_one_or_none(self) -> object:
        return self._value

    def scalars(self) -> _Res:
        return self

    def all(self) -> list[object]:
        return self._rows


def _build_client(
    role: str, *, with_csrf_override: bool = False
) -> tuple[TestClient, User, MagicMock]:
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
    if with_csrf_override:
        app.dependency_overrides[require_csrf] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "tok")
    return client, user, fake_db


def test_all_12_categories_map_to_valid_p2_templates() -> None:
    assert len(CATEGORY_TO_TEMPLATE) == 12
    for cat, tmpl_key in CATEGORY_TO_TEMPLATE.items():
        spec = get_template(tmpl_key)
        assert spec.key == tmpl_key, f"{cat} mapped to unknown template {tmpl_key}"


def test_empty_db_fabricates_zero_recommendations() -> None:
    db = MagicMock()
    db.execute.return_value = _Res(rows=[])
    cands, scanned = generate_candidates(db, org_id=uuid4())
    assert scanned == 0
    assert cands == []


def test_scoring_integrity_reliability_freshness_interests_and_cap() -> None:
    high_score, high_conf, high_brk = _score_candidate(
        reliability="A",
        freshness="fresh",
        severity="critical",
        sectors=["bfsi"],
        regions=["india"],
        focus_sectors={"bfsi"},
        focus_regions={"india"},
        evidence_gap_score=15,
    )
    low_score, low_conf, _ = _score_candidate(
        reliability="F",
        freshness="stale",
        severity="low",
        sectors=["retail"],
        regions=["global"],
        focus_sectors={"bfsi"},
        focus_regions={"india"},
        evidence_gap_score=0,
        novelty_penalty=15,
    )
    assert high_score > low_score
    assert high_conf > low_conf
    assert high_conf <= 90
    assert (
        high_brk["sector_region_score"] == 20
    )  # india(6) + bfsi(10) + india_focus(8) capped at 20


def test_generate_candidates_grounded_across_real_entities() -> None:
    org_id = uuid4()
    now = datetime.now(UTC)
    src = IntelligenceSource(
        id=uuid4(), name="CERT-In RSS", reliability_tier="A_completely_reliable"
    )
    adv = CertInAdvisory(
        id=uuid4(),
        organization_id=org_id,
        source_id=src.id,
        advisory_id="CIVN-2026-0101",
        advisory_type="vulnerability_note",
        severity="critical",
        title="Critical flaw impacting BFSI portal in India",
        original_url="https://www.cert-in.org.in/example",
        cve_ids=["CVE-2026-5001"],
        published_at=now - timedelta(days=1),
        collected_at=now,
    )
    item = IntelligenceItem(
        id=uuid4(),
        organization_id=org_id,
        source_id=src.id,
        source_name_snapshot="CERT-In RSS",
        canonical_url="https://example.org/phish-cloud",
        title="Phishing campaign targeting cloud OAuth MFA in Indian BFSI",
        summary="UPI and IAM credential lures observed.",
        threat_type="phishing",
        severity_hint="high",
        region="india",
        published_at=now - timedelta(days=2),
        collected_at=now,
    )
    actor = ThreatActor(
        id=uuid4(),
        organization_id=org_id,
        name="SideWinder Sample",
        slug="sidewinder-sample",
        actor_type="nation_state",
        activity_status="active",
        attribution_confidence=60,
        target_sectors=["defence"],
        target_regions=["india"],
        updated_at=now,
    )
    mw = MalwareFamily(
        id=uuid4(),
        organization_id=org_id,
        name="LockSample",
        slug="locksample",
        malware_type="ransomware",
        activity_status="active",
        updated_at=now,
    )
    camp = Campaign(
        id=uuid4(),
        organization_id=org_id,
        name="Operation Monsoon",
        slug="operation-monsoon",
        status="active",
        cve_ids=["CVE-2026-5001"],
        target_regions=["india"],
        updated_at=now,
    )
    vuln = Vulnerability(
        id=uuid4(),
        organization_id=org_id,
        cve_id="CVE-2026-5001",
        title="Edge Gateway RCE",
        severity="critical",
        is_kev=True,
        remediation_status="unpatched",
        source_name="CISA KEV",
        published_at=now - timedelta(days=1),
        updated_at=now,
    )
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="domain",
        raw_value="c2.sample.test",
        normalized_value="c2.sample.test",
        defanged_value="c2[.]sample[.]test",
        severity="high",
        source_name="Internal",
        created_at=now,
    )

    db = MagicMock()
    db.execute.side_effect = [
        _Res(rows=[src]),
        _Res(rows=[adv]),
        _Res(rows=[item]),
        _Res(rows=[actor]),
        _Res(rows=[mw]),
        _Res(rows=[camp]),
        _Res(rows=[vuln]),
        _Res(rows=[ioc]),
        _Res(rows=[]),  # enrichment_rows empty -> gap
        _Res(rows=[]),  # risk_rows
        _Res(rows=[]),  # hunt_cases empty -> first-hunt-gap
    ]
    cands, scanned = generate_candidates(
        db,
        org_id=org_id,
        window_days=30,
        focus_sectors=["bfsi", "defence"],
        focus_regions=["india"],
        now=now,
    )
    assert scanned == 7
    cats = {c.category for c in cands}
    assert {
        "certin_gov_advisory",
        "threat_actor_apt",
        "ransomware_extortion",
        "campaign_intelligence",
        "vulnerability_exploitation",
        "ioc_infrastructure",
        "phishing_fraud_bec",
        "cloud_identity",
        "sector_geography",
        "threat_hunting_detection",
        "strategic_executive_brief",
    }.issubset(cats)
    assert all(c.confidence <= 90 for c in cands)
    assert all(c.epistemic_label == "hypothesis" for c in cands)
    ioc_rec = next(c for c in cands if c.category == "ioc_infrastructure")
    assert ioc_rec.trigger_entities[0]["defanged_value"] == "c2[.]sample[.]test"


def test_idempotent_regeneration_preserves_decisions(monkeypatch: pytest.MonkeyPatch) -> None:
    org_id = uuid4()
    actor_id = uuid4()
    existing_rec = TopicRecommendation(
        id=uuid4(),
        organization_id=org_id,
        dedup_key="certin_gov_advisory:civn-2026-0101",
        category="certin_gov_advisory",
        title="Old title",
        why_suggested="Old reason",
        relevance_score=50,
        severity="high",
        confidence=60,
        epistemic_label="hypothesis",
        data_freshness="fresh",
        recommended_template_key="security_advisory_certin",
        generated_at=datetime.now(UTC),
    )
    existing_dec = TopicRecommendationDecision(
        id=uuid4(),
        organization_id=org_id,
        recommendation_id=existing_rec.id,
        user_id=actor_id,
        decision="accepted",
        decided_at=datetime.now(UTC),
    )

    cand = SimpleNamespace(
        dedup_key="certin_gov_advisory:civn-2026-0101",
        category="certin_gov_advisory",
        title="Refreshed title",
        why_suggested="Refreshed reason",
        relevance_score=82,
        severity="critical",
        source_reliability="A",
        confidence=80,
        epistemic_label="hypothesis",
        data_freshness="fresh",
        date_range_start=None,
        date_range_end=None,
        sectors=["bfsi"],
        regions=["india"],
        trigger_entities=[],
        suggested_questions=[],
        recommended_pivots=[],
        recommended_template_key="security_advisory_certin",
        limitations=None,
        signal_breakdown={"source_reliability_score": 30},
    )
    monkeypatch.setattr(recs_service, "generate_candidates", lambda *_a, **_kw: ([cand], 1))
    db = MagicMock()
    db.execute.side_effect = [
        _Res(value=None),  # UserSettings
        _Res(rows=[existing_rec]),
        _Res(rows=[existing_dec]),
    ]
    scanned, created, updated, items = generate_and_persist(
        db, org_id=org_id, actor_user_id=actor_id
    )
    assert scanned == 1
    assert created == 0
    assert updated == 1
    assert items[0].title == "Refreshed title"
    assert items[0].decision is not None
    assert items[0].decision.decision == "accepted"


def test_convert_to_hunt_report_and_bookmark(monkeypatch: pytest.MonkeyPatch) -> None:
    org_id = uuid4()
    actor_id = uuid4()
    adv_id = uuid4()
    rec = TopicRecommendation(
        id=uuid4(),
        organization_id=org_id,
        dedup_key="certin_gov_advisory:civn-2026-9999",
        category="certin_gov_advisory",
        title="Investigate CIVN-2026-9999",
        why_suggested="High-severity advisory.",
        relevance_score=88,
        severity="high",
        confidence=78,
        epistemic_label="hypothesis",
        data_freshness="fresh",
        recommended_template_key="security_advisory_certin",
        trigger_entities=[
            {"entity_type": "certin_advisory", "entity_id": str(adv_id), "label": "CIVN"}
        ],
        suggested_questions=["Are assets patched?"],
        generated_at=datetime.now(UTC),
    )

    fake_case = SimpleNamespace(id=uuid4(), case_code="TNX-HUNT-2026-0001")
    fake_report = SimpleNamespace(id=uuid4(), report_number="TNX-RPT-2026-0001")
    fake_bm = SimpleNamespace(id=uuid4())
    monkeypatch.setattr(recs_service, "create_case", lambda *_a, **_kw: fake_case)
    monkeypatch.setattr(recs_service, "create_report", lambda *_a, **_kw: fake_report)
    monkeypatch.setattr(recs_service, "create_bookmark", lambda *_a, **_kw: fake_bm)

    db = MagicMock()
    db.execute.return_value = _Res(value=None)
    dec_hunt, case_id, case_code = convert_to_hunt(
        db, org_id=org_id, actor_user_id=actor_id, rec=rec, title_override=None, note="Go"
    )
    assert dec_hunt.decision == "converted_to_hunt"
    assert case_id == fake_case.id
    assert case_code == "TNX-HUNT-2026-0001"

    dec_rpt, rpt_id, rpt_num = convert_to_report(
        db, org_id=org_id, actor_user_id=actor_id, rec=rec, title_override=None, note=None
    )
    assert dec_rpt.decision == "converted_to_report"
    assert rpt_id == fake_report.id
    assert rpt_num == "TNX-RPT-2026-0001"

    dec_bm = record_triage_decision(
        db, org_id=org_id, actor_user_id=actor_id, rec=rec, decision="bookmarked", note="Save"
    )
    assert dec_bm.decision == "bookmarked"
    assert dec_bm.linked_bookmark_id == fake_bm.id


def test_router_rbac_csrf_and_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recs_router, "set_tenant_context", lambda *_a, **_kw: None)

    viewer_client, _, _ = _build_client("viewer", with_csrf_override=True)
    assert (
        viewer_client.post("/api/v1/recommendations/generate", json={"window_days": 30}).status_code
        == 403
    )

    nocsrf_client, _, _ = _build_client("analyst", with_csrf_override=False)
    assert (
        nocsrf_client.post("/api/v1/recommendations/generate", json={"window_days": 30}).status_code
        == 403
    )

    analyst_client, analyst_user, db = _build_client("analyst", with_csrf_override=True)
    rec = TopicRecommendation(
        id=uuid4(),
        organization_id=analyst_user.organization_id,
        dedup_key="threat_actor_apt:demo",
        category="threat_actor_apt",
        title="Assess APT Demo",
        why_suggested="Active actor.",
        relevance_score=80,
        severity="high",
        source_reliability="B",
        confidence=72,
        epistemic_label="hypothesis",
        data_freshness="fresh",
        sectors=["bfsi"],
        regions=["india"],
        trigger_entities=[],
        suggested_questions=[],
        recommended_pivots=[],
        recommended_template_key="apt_assessment",
        signal_breakdown={"source_reliability_score": 25},
        engine_version="p4.1",
        generated_at=datetime.now(UTC),
    )
    db.execute.side_effect = [_Res(rows=[rec]), _Res(rows=[])]
    resp = analyst_client.get(
        "/api/v1/recommendations?category=threat_actor_apt&region=india&min_confidence=60&decision_state=active"
    )
    assert resp.status_code == 200
    assert resp.json()["total"] == 1
    assert resp.json()["items"][0]["title"] == "Assess APT Demo"

    # Extra field rejected
    bad = analyst_client.post(
        "/api/v1/recommendations/generate",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"window_days": 30, "surprise": True},
    )
    assert bad.status_code == 422
