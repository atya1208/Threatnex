from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseHealthResult, DatabaseManager
from app.db.models import (
    IOC,
    CertInAdvisory,
    IntelligenceItem,
    IOCEnrichmentRecord,
    IOCReputationResult,
    IOCRiskAssessment,
    User,
    UserSession,
)
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.risk_assessment.engine import evaluate_ioc_risk
from app.modules.risk_assessment.schemas import RecordReputationRequest
from app.modules.risk_assessment.service import evaluate_and_persist_risk, record_reputation
from app.modules.security.crypto import hash_token_sha256

risk_router = importlib.import_module("app.modules.risk_assessment.router")
risk_service = importlib.import_module("app.modules.risk_assessment.service")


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
        latency_ms=4.0,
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


def test_multi_signal_critical_evaluation_and_confidence_cap() -> None:
    now = datetime.now(UTC)
    org_id = uuid4()
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="domain",
        raw_value="c2-node.duckdns.org",
        normalized_value="c2-node.duckdns.org",
        defanged_value="c2-node[.]duckdns[.]org",
        source_name="SOC",
        status="active",
        sighting_count=5,
        validation_warnings=[
            {"code": "dynamic_dns_suffix", "message": "Matches dynamic-DNS suffix."},
            {"code": "high_entropy_label", "message": "High entropy."},
        ],
    )
    intel = IntelligenceItem(
        id=uuid4(),
        organization_id=None,
        source_id=uuid4(),
        source_name_snapshot="Feed",
        canonical_url="https://feed.example/1",
        title="Active phishing kit using c2-node.duckdns.org",
        content_hash="a" * 64,
        collected_at=now,
        extracted_iocs={
            "ipv4": [],
            "domains": ["c2-node.duckdns.org"],
            "urls": [],
            "hashes": [],
            "emails": [],
        },
    )
    certin = CertInAdvisory(
        id=uuid4(),
        organization_id=None,
        advisory_id="CIVN-2026-0099",
        advisory_type="vulnerability_note",
        severity="high",
        title="Campaign referencing c2-node.duckdns.org",
        summary="Observe c2-node.duckdns.org IOC.",
        original_url="https://www.cert-in.org.in/advisory",
        collected_at=now,
    )
    rdap_enr = IOCEnrichmentRecord(
        id=uuid4(),
        organization_id=org_id,
        ioc_id=ioc.id,
        provider="rdap",
        lookup_target="c2-node.duckdns.org",
        status="ok",
        normalized_data={"registration_date": (now - timedelta(days=5)).isoformat()},
        duration_ms=10,
        queried_at=now - timedelta(hours=1),
        expires_at=now + timedelta(hours=23),
    )
    rep = IOCReputationResult(
        id=uuid4(),
        organization_id=org_id,
        ioc_id=ioc.id,
        provider="manual_provider_report",
        verdict="malicious",
        provider_score=95,
        confidence=90,
        evidence_summary="Confirmed malicious in sandbox report.",
        epistemic_label="source_claim",
        checked_at=now,
        expires_at=now + timedelta(days=7),
    )

    out = evaluate_ioc_risk(
        ioc=ioc,
        intel_items=[intel],
        certin_advisories=[certin],
        enrichment_records=[rdap_enr],
        reputation_results=[rep],
        now=now,
    )
    assert out.risk_band == "critical"
    assert out.risk_score is not None and out.risk_score >= 80
    assert out.confidence <= 90
    assert out.data_completeness == "complete"
    assert out.missing_evidence_count == 0
    codes = {s["code"] for s in out.signals}
    assert "internal_intel_match" in codes
    assert "certin_advisory_match" in codes
    assert "rdap_recently_registered" in codes
    assert "rep_malicious_manual_provider_report" in codes
    assert "m21_dynamic_dns_suffix" in codes


def test_unknown_insufficient_evidence_when_only_unavailable_or_timeout_data() -> None:
    now = datetime.now(UTC)
    org_id = uuid4()
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="sha256",
        raw_value="c" * 64,
        normalized_value="c" * 64,
        defanged_value="c" * 64,
        source_name="SOC",
        status="new",
        sighting_count=1,
        validation_warnings=[],
    )
    enr_timeout = IOCEnrichmentRecord(
        id=uuid4(),
        organization_id=org_id,
        ioc_id=ioc.id,
        provider="dns_doh",
        lookup_target="c" * 64,
        status="timeout",
        duration_ms=8000,
        queried_at=now,
    )
    rep_unavail = IOCReputationResult(
        id=uuid4(),
        organization_id=org_id,
        ioc_id=ioc.id,
        provider="public_blocklist_note",
        verdict="unavailable",
        confidence=50,
        epistemic_label="source_claim",
        checked_at=now,
    )

    out = evaluate_ioc_risk(
        ioc=ioc,
        intel_items=[],
        certin_advisories=[],
        enrichment_records=[enr_timeout],
        reputation_results=[rep_unavail],
        now=now,
    )
    assert out.risk_band == "unknown"
    assert out.risk_score is None
    assert out.data_completeness == "insufficient"
    assert out.confidence <= 25
    assert out.missing_evidence_count == 2
    assert any("does NOT prove the indicator is benign" in lim for lim in out.limitations)


def test_explicit_analyst_benign_lowers_score_only_when_confirmed() -> None:
    now = datetime.now(UTC)
    ioc = IOC(
        id=uuid4(),
        organization_id=uuid4(),
        ioc_type="domain",
        raw_value="corp.example.org",
        normalized_value="corp.example.org",
        defanged_value="corp[.]example[.]org",
        source_name="SOC",
        status="benign",
        sighting_count=1,
        validation_warnings=[],
    )
    out = evaluate_ioc_risk(
        ioc=ioc,
        intel_items=[],
        certin_advisories=[],
        enrichment_records=[],
        reputation_results=[],
        now=now,
    )
    assert out.risk_band == "low"
    assert out.risk_score == 0
    assert out.epistemic_label == "analyst_assessment"
    assert any(s["code"] == "analyst_confirmed_benign" for s in out.signals)


def test_record_reputation_ssrf_guard_and_audit_events(monkeypatch: pytest.MonkeyPatch) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        risk_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw)
    )
    org_id = uuid4()
    user_id = uuid4()
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="93.184.216.34",
        normalized_value="93.184.216.34",
        defanged_value="93[.]184[.]216[.]34",
        source_name="SOC",
        status="new",
        sighting_count=1,
        validation_warnings=[],
    )
    fake_db = MagicMock()
    fake_db.execute.return_value.scalars.return_value.all.return_value = []

    from app.modules.security.ssrf import SSRFBlockedError

    with pytest.raises(SSRFBlockedError):
        record_reputation(
            fake_db,
            ioc=ioc,
            actor_org_id=org_id,
            actor_user_id=user_id,
            payload=RecordReputationRequest(
                provider="manual_provider_report",
                verdict="malicious",
                confidence=80,
                source_reference_url="http://169.254.169.254/latest/meta-data",
            ),
        )

    rep = record_reputation(
        fake_db,
        ioc=ioc,
        actor_org_id=org_id,
        actor_user_id=user_id,
        payload=RecordReputationRequest(
            provider="manual_provider_report",
            verdict="suspicious",
            provider_score=65,
            confidence=75,
            source_reference_url="https://advisory.example.org/r1",
            evidence_summary="Analyst verified note",
        ),
    )
    assert rep.verdict == "suspicious"
    assert audit_calls[0]["action"] == "risk.reputation_recorded"

    assessment = evaluate_and_persist_risk(
        fake_db,
        ioc=ioc,
        actor_org_id=org_id,
        actor_user_id=user_id,
    )
    assert isinstance(assessment, IOCRiskAssessment)
    assert audit_calls[1]["action"] == "risk.assessment_evaluated"


def test_risk_endpoints_rbac_csrf_and_cross_org_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(risk_router, "set_tenant_context", lambda *_a, **_kw: None)

    viewer_client, _, _ = _build_client("viewer")
    assert (
        viewer_client.post(
            f"/api/v1/risk-assessment/iocs/{uuid4()}/evaluate",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={},
        ).status_code
        == 403
    )
    assert (
        viewer_client.post(
            f"/api/v1/risk-assessment/iocs/{uuid4()}/reputation",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"provider": "manual_provider_report", "verdict": "malicious"},
        ).status_code
        == 403
    )

    analyst_client, analyst, sess = _build_client("analyst")
    # Missing CSRF blocked
    assert (
        analyst_client.post(
            f"/api/v1/risk-assessment/iocs/{uuid4()}/evaluate",
            json={},
        ).status_code
        == 403
    )

    # Cross-org / missing IOC -> 404
    analyst_client.app.dependency_overrides[require_csrf] = lambda: (sess, analyst)  # type: ignore[attr-defined]
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    assert (
        analyst_client.post(
            f"/api/v1/risk-assessment/iocs/{uuid4()}/evaluate",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={},
        ).status_code
        == 404
    )

    # Summary endpoint
    fake_db.execute.return_value.scalars.return_value.all.return_value = []
    sum_resp = analyst_client.get("/api/v1/risk-assessment/summary")
    assert sum_resp.status_code == 200
    assert sum_resp.json()["by_risk_band"]["unknown"] == 0
