from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import app.main  # noqa: F401
from app.cli import scheduler
from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    IOC,
    AuditLog,
    HuntCase,
    IntelligenceSource,
    IntelRequirement,
    OrgAsset,
    ShiftHandover,
    StixExchangeRun,
    ThreatReport,
    User,
    UserSession,
    WatchlistHit,
)
from app.main import create_app
from app.modules.ai_assistant.assessment import ATTRIBUTION_CAVEAT, build_cti_assessment
from app.modules.ai_assistant.evidence import build_evidence_grounded_output
from app.modules.assets import router as assets_router
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.handovers import router as handovers_router
from app.modules.reports.service import _ensure_mutable
from app.modules.requirements import router as reqs_router
from app.modules.security.crypto import hash_token_sha256
from app.modules.stix_taxii import router as stix_router
from app.modules.stix_taxii.stix_codec import _TLP_MARKING_IDS


class _ScalarResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)

    def first(self) -> Any:
        return self._rows[0] if self._rows else None


class _ExecResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> _ScalarResult:
        return _ScalarResult(self._rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None

    def scalar_one(self) -> Any:
        return self._rows[0] if self._rows else 0


class _CampaignMemoryDB:
    """Tenant-aware in-memory DB stub enforcing organization_id filtering like FORCE RLS."""

    def __init__(self) -> None:
        self.assets: list[OrgAsset] = []
        self.hits: list[WatchlistHit] = []
        self.reqs: list[IntelRequirement] = []
        self.cases: list[HuntCase] = []
        self.reports: list[ThreatReport] = []
        self.handovers: list[ShiftHandover] = []
        self.iocs: list[IOC] = []
        self.runs: list[StixExchangeRun] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, OrgAsset):
            self.assets.append(obj)
        elif isinstance(obj, WatchlistHit):
            self.hits.append(obj)
        elif isinstance(obj, IntelRequirement):
            self.reqs.append(obj)
        elif isinstance(obj, HuntCase):
            self.cases.append(obj)
        elif isinstance(obj, ThreatReport):
            self.reports.append(obj)
        elif isinstance(obj, ShiftHandover):
            self.handovers.append(obj)
        elif isinstance(obj, IOC):
            self.iocs.append(obj)
        elif isinstance(obj, StixExchangeRun):
            self.runs.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        return None

    def refresh(self, _obj: Any) -> None:
        return None

    def delete(self, _obj: Any) -> None:
        return None

    def _scope(self, rows: list[Any], uuids: list[UUID]) -> list[Any]:
        if not uuids:
            return list(rows)
        if len(uuids) >= 2:
            exact = [r for r in rows if r.id in uuids and r.organization_id in uuids]
            if exact:
                return exact
            return [r for r in rows if r.organization_id in uuids and r.id in uuids]
        return [r for r in rows if r.organization_id == uuids[0] or r.id == uuids[0]]

    def execute(self, stmt: Any, *_args: Any, **_kwargs: Any) -> _ExecResult:
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        params = list(stmt.compile().params.values())
        uuids = [v for v in params if isinstance(v, UUID)]
        sql = str(stmt)

        if "count(" in sql.lower():
            if "intel_requirements" in sql:
                return _ExecResult([len(self._scope(self.reqs, uuids))])
            if "hunt_cases" in sql:
                return _ExecResult([len(self._scope(self.cases, uuids))])
            if "shift_handovers" in sql:
                return _ExecResult([len(self._scope(self.handovers, uuids))])
            return _ExecResult([0])

        if entity is OrgAsset:
            return _ExecResult(self._scope(self.assets, uuids))
        if entity is WatchlistHit:
            return _ExecResult(self._scope(self.hits, uuids))
        if entity is IntelRequirement:
            return _ExecResult(self._scope(self.reqs, uuids))
        if entity is HuntCase:
            return _ExecResult(self._scope(self.cases, uuids))
        if entity is ThreatReport:
            return _ExecResult(self._scope(self.reports, uuids))
        if entity is ShiftHandover:
            param_map = stmt.compile().params
            rows = self._scope(self.handovers, uuids)
            if "carried_over_from_id =" in sql:
                target_id = next(
                    (
                        v
                        for k, v in param_map.items()
                        if "carried_over_from_id" in k and isinstance(v, UUID)
                    ),
                    None,
                )
                if target_id is not None:
                    rows = [r for r in self.handovers if r.carried_over_from_id == target_id]
                else:
                    rows = []
            return _ExecResult(rows)
        if entity is IOC:
            return _ExecResult(self._scope(self.iocs, uuids))
        if entity is StixExchangeRun:
            return _ExecResult(self._scope(self.runs, uuids))
        return _ExecResult([])


def _build_client(
    db: _CampaignMemoryDB,
    *,
    org_id: UUID,
    user_id: UUID | None = None,
    role: str = "analyst",
) -> tuple[TestClient, UUID]:
    uid = user_id or uuid4()
    user = User(
        id=uid,
        organization_id=org_id,
        email=f"{role}-{str(uid)[:6]}@threatnex.example",
        password_hash="not-used",
        display_name=role.title(),
        role=role,
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=org_id,
        token_hash=hash_token_sha256(f"tok-{uid}"),
        csrf_token_hash=hash_token_sha256("csrf-e2e"),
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


def test_india_priority_phishing_campaign_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _CampaignMemoryDB()
    org_a = uuid4()
    org_b = uuid4()
    hdrs = {CSRF_HEADER_NAME: "csrf-e2e"}
    now = datetime.now(UTC)

    for mod in (assets_router, reqs_router, handovers_router, stix_router):
        monkeypatch.setattr(mod, "set_tenant_context", lambda *_a, **_kw: None)

    analyst_a, uid_a = _build_client(db, org_id=org_a, role="analyst")
    viewer_a, _ = _build_client(db, org_id=org_a, role="viewer")
    analyst_b, _ = _build_client(db, org_id=org_b, role="analyst")

    # 1. Seed P1_INDIA PIR/RFI (M48) and crown-jewel asset (M50).
    pir_resp = analyst_a.post(
        "/api/v1/requirements",
        json={
            "requirement_type": "pir",
            "title": "Monitor phishing targeting Indian banking portals",
            "question": "Are credential-harvesting domains impersonating portal-verify.example?",
            "priority": "critical",
            "geo_tier": "P1_INDIA",
        },
        headers=hdrs,
    )
    assert pir_resp.status_code == 201
    assert pir_resp.json()["geo_tier"] == "P1_INDIA"

    asset_resp = analyst_a.post(
        "/api/v1/assets",
        json={
            "asset_type": "domain",
            "value": "portal-verify.example",
            "criticality": "crown_jewel",
            "geo_tier": "P1_INDIA",
        },
        headers=hdrs,
    )
    assert asset_resp.status_code == 201

    # Viewer and missing CSRF are rejected (403) on POST /assets/match.
    assert (
        viewer_a.post(
            "/api/v1/assets/match",
            json={"candidates": ["portal-verify.example"]},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        analyst_a.post(
            "/api/v1/assets/match",
            json={"candidates": ["portal-verify.example"]},
        ).status_code
        == 403
    )
    match_resp = analyst_a.post(
        "/api/v1/assets/match",
        json={"candidates": ["portal-verify.example"]},
        headers=hdrs,
    )
    assert match_resp.status_code == 200
    assert match_resp.json()["total_hits"] == 1

    # 2. Seed aged P1_INDIA WatchlistHit -> Unified Triage -> Promote to HuntCase.
    hit = WatchlistHit(
        id=uuid4(),
        organization_id=org_a,
        asset_id=UUID(asset_resp.json()["id"]),
        source_type="intel_item",
        source_id=uuid4(),
        matched_term="portal-verify[.]example",
        dedup_hash="e2e-dedup-p1-india",
        geo_tier="P1_INDIA",
        triage_status="new",
        created_at=now - timedelta(hours=6),
        updated_at=now - timedelta(hours=6),
    )
    db.hits.append(hit)

    summary_resp = analyst_a.get("/api/v1/assets/hits/summary")
    assert summary_resp.status_code == 200
    assert summary_resp.json()["p1_india_count"] == 1
    assert summary_resp.json()["stale_count"] >= 1

    tri_resp = analyst_a.patch(
        f"/api/v1/assets/hits/{hit.id}",
        json={"triage_status": "triaging"},
        headers=hdrs,
    )
    assert tri_resp.status_code == 200
    assert tri_resp.json()["triage_status"] == "triaging"

    promo_resp = analyst_a.post(
        f"/api/v1/assets/hits/{hit.id}/promote-to-hunt",
        json={"title": "P1 India Phishing Triage — portal-verify[.]example"},
        headers=hdrs,
    )
    assert promo_resp.status_code == 200
    case_id = promo_resp.json()["hunt_case_id"]
    assert promo_resp.json()["created"] is True

    # Duplicate promotion -> 409; reuse_existing=true -> 200/201 with reused=True.
    dup_resp = analyst_a.post(
        f"/api/v1/assets/hits/{hit.id}/promote-to-hunt",
        json={"reuse_existing": False},
        headers=hdrs,
    )
    assert dup_resp.status_code == 409
    reuse_resp = analyst_a.post(
        f"/api/v1/assets/hits/{hit.id}/promote-to-hunt",
        json={"reuse_existing": True},
        headers=hdrs,
    )
    assert reuse_resp.status_code in (200, 201)
    assert reuse_resp.json()["reused"] is True
    assert reuse_resp.json()["hunt_case_id"] == case_id

    # 3. Evidence-grounded AI assessment (defanged IOC, India caveat, intelligence gaps).
    citations = [
        {
            "label": "WatchlistHit AST-IN-01",
            "source_name": "CERT-In / Internal Watchlist",
            "observed_at": now.isoformat(),
        }
    ]
    sample_text = (
        "Credential phishing lure hxxp://portal-verify[.]example observed targeting "
        "India banking sector from RFC5737 host 198.51.100.42."
    )
    ev = build_evidence_grounded_output(
        output_text=(
            "Observed phishing lure hxxp://portal-verify[.]example referencing India banking. "
            "No confirmed attribution established."
        ),
        citations=citations,
        extracted_iocs_defanged={"urls": ["hxxp://portal-verify[.]example"]},
        source_entity_type="hunt_case",
        raw_input_text=sample_text,
    )
    assessment = build_cti_assessment(
        text=sample_text,
        evidence_grounded=ev,
        citations=citations,
        source_entity_type="hunt_case",
    )
    india_rel = assessment["india_relevance"]
    assert isinstance(india_rel, dict)
    assert india_rel["geo_tier"] == "P1_INDIA"
    assert india_rel["attribution_caveat"] == ATTRIBUTION_CAVEAT
    assert "ip geolocation" in str(india_rel["attribution_caveat"]).lower()

    # 4. Report Studio immutability (approved report rejects mutation with 409 Conflict).
    approved_report = ThreatReport(
        id=uuid4(),
        organization_id=org_a,
        title="India Banking Phishing Advisory",
        author_user_id=uid_a,
        classification="tlp_green",
        workflow_status="approved",
        created_at=now,
        updated_at=now,
    )
    private_report = ThreatReport(
        id=uuid4(),
        organization_id=org_a,
        title="Internal Analyst Scratchpad",
        author_user_id=uuid4(),
        classification="tlp_green",
        workflow_status="draft",
        created_at=now,
        updated_at=now,
    )
    private_report.visibility = "private"  # type: ignore[attr-defined]
    db.reports.extend([approved_report, private_report])

    with pytest.raises(HTTPException) as imm_exc:
        _ensure_mutable(approved_report)
    assert imm_exc.value.status_code == 409

    # 5. STIX 2.1 export gates: TLP:RED hard block, TLP:AMBER consent, visibility exclusion.
    db.iocs.extend(
        [
            IOC(
                id=uuid4(),
                organization_id=org_a,
                ioc_type="ipv4",
                raw_value="198.51.100.42",
                normalized_value="198.51.100.42",
                defanged_value="198[.]51[.]100[.]42",
                source_name="Internal Watchlist",
                classification="tlp_green",
                epistemic_label="observed_fact",
                created_at=now,
                updated_at=now,
            ),
            IOC(
                id=uuid4(),
                organization_id=org_a,
                ioc_type="domain",
                raw_value="portal-verify.example",
                normalized_value="portal-verify.example",
                defanged_value="portal-verify[.]example",
                source_name="Partner Share",
                classification="tlp_amber",
                epistemic_label="source_claim",
                created_at=now,
                updated_at=now,
            ),
            IOC(
                id=uuid4(),
                organization_id=org_a,
                ioc_type="ipv4",
                raw_value="203.0.113.9",
                normalized_value="203.0.113.9",
                defanged_value="203[.]0[.]113[.]9",
                source_name="Restricted Feed",
                classification="tlp_red",
                epistemic_label="source_claim",
                created_at=now,
                updated_at=now,
            ),
        ]
    )

    assert (
        analyst_a.post(
            "/api/v1/stix-taxii/export",
            json={"entity_types": ["indicator"], "include_red": True},
            headers=hdrs,
        ).status_code
        == 403
    )
    exp_default = analyst_a.post(
        "/api/v1/stix-taxii/export",
        json={"entity_types": ["indicator", "report"]},
        headers=hdrs,
    )
    assert exp_default.status_code == 200
    assert exp_default.headers["X-Threatnex-Excluded-TLP"] == "2"  # amber + red
    assert exp_default.headers["X-Threatnex-Excluded-Visibility"] == "1"  # private report
    def_objs = exp_default.json()["objects"]
    assert len([o for o in def_objs if o["type"] == "indicator"]) == 1
    assert len([o for o in def_objs if o["type"] == "report"]) == 1

    exp_amber = analyst_a.post(
        "/api/v1/stix-taxii/export",
        json={"entity_types": ["indicator"], "include_amber": True},
        headers=hdrs,
    )
    assert exp_amber.status_code == 200
    assert exp_amber.headers["X-Threatnex-Excluded-TLP"] == "1"  # red only
    amb_marking_ids = {
        o["id"] for o in exp_amber.json()["objects"] if o["type"] == "marking-definition"
    }
    assert _TLP_MARKING_IDS["tlp_amber"] in amb_marking_ids
    assert _TLP_MARKING_IDS["tlp_red"] not in amb_marking_ids

    # 6. Shift Handover sign-off, carryover, duplicate guard (409) & immutability (409).
    ho_resp = analyst_a.post(
        "/api/v1/handovers",
        json={"shift_label": "Day Shift", "summary": "Monitoring P1 India phishing lure"},
        headers=hdrs,
    )
    assert ho_resp.status_code == 201
    ho_id = ho_resp.json()["id"]
    sign_resp = analyst_a.post(f"/api/v1/handovers/{ho_id}/sign-off", headers=hdrs)
    assert sign_resp.status_code == 200
    assert sign_resp.json()["status"] == "signed_off"
    assert sign_resp.json()["geo_tier_summary"]["P1_INDIA"] >= 1

    assert (
        analyst_a.patch(
            f"/api/v1/handovers/{ho_id}",
            json={"summary": "Tampered after sign-off"},
            headers=hdrs,
        ).status_code
        == 409
    )
    carry_resp = analyst_a.post(
        "/api/v1/handovers/carryover",
        json={"shift_label": "Night Shift"},
        headers=hdrs,
    )
    assert carry_resp.status_code == 201
    assert carry_resp.json()["carried_over_from_id"] == ho_id
    dup_carry = analyst_a.post(
        f"/api/v1/handovers/{ho_id}/carryover",
        json={"shift_label": "Duplicate Night"},
        headers=hdrs,
    )
    assert dup_carry.status_code == 409

    # 7. Scheduler backoff, redaction & recovery.
    src = IntelligenceSource(
        id=uuid4(),
        organization_id=org_a,
        name="CERT-In Feed",
        url="https://example.org/certin.xml",
        source_type="rss",
        category="cert_advisory",
        region="india",
        is_enabled=True,
        poll_interval_minutes=60,
        reliability_tier="A_completely_reliable",
        last_status="ok",
        consecutive_failures=0,
        next_retry_at=None,
    )
    fails, next_retry = scheduler.record_source_poll_failure(
        db,  # type: ignore[arg-type]
        src,
        org_id=org_a,
        actor_user_id=uid_a,
        error="HTTP 503 api_key=secret-demo-token",
        now=now,
    )
    assert fails == 1
    assert next_retry == now + timedelta(minutes=10)
    assert "secret-demo-token" not in (src.last_error or "")
    scheduler.record_source_poll_success(src)
    assert src.consecutive_failures == 0
    assert src.next_retry_at is None

    # 8. Cross-org isolation: Org B sees zero Org A records and cannot mutate Org A handover.
    assert analyst_b.get("/api/v1/assets/hits/summary").json()["total"] == 0
    assert analyst_b.get("/api/v1/handovers").json() == []
    assert (
        analyst_b.patch(
            f"/api/v1/handovers/{ho_id}",
            json={"summary": "Cross-org hijack attempt"},
            headers=hdrs,
        ).status_code
        == 404
    )
    exp_b = analyst_b.post(
        "/api/v1/stix-taxii/export",
        json={"entity_types": ["indicator", "report"]},
        headers=hdrs,
    )
    assert exp_b.status_code == 200
    assert exp_b.json()["objects"] == []
