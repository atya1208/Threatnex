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
    HuntCase,
    HuntEdge,
    HuntEvidence,
    HuntNode,
    HuntTimelineEvent,
    IntelligenceBookmark,
    IOCEnrichmentRecord,
    IOCRiskAssessment,
    RetentionPolicy,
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
from app.modules.hunting.pivots import execute_local_pivot
from app.modules.hunting.retention import (
    DEFAULT_POLICIES,
    list_or_default_policies,
    run_retention_dry_run,
)
from app.modules.hunting.schemas import (
    HuntCaseCreateRequest,
    HuntCaseUpdateRequest,
    HuntEdgeCreateRequest,
    HuntNodeCreateRequest,
)
from app.modules.hunting.service import (
    add_edge,
    add_node,
    build_replay_steps,
    clone_case,
    create_case,
    update_case,
)
from app.modules.reports.autopopulate import assemble_from_context
from app.modules.reports.templates import get_template
from app.modules.security.crypto import hash_token_sha256

hunting_router = importlib.import_module("app.modules.hunting.router")


class _ScalarResult:
    def __init__(self, value: object = None, rows: list[object] | None = None) -> None:
        self._value = value
        self._rows = rows if rows is not None else []

    def scalar_one(self) -> object:
        return self._value

    def scalar_one_or_none(self) -> object:
        return self._value

    def scalars(self) -> _ScalarResult:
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


def test_create_update_and_clone_case_lifecycle() -> None:
    org_id = uuid4()
    actor_id = uuid4()
    added: list[object] = []
    db = MagicMock()

    def _add(obj: object) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()  # type: ignore[attr-defined]
        if hasattr(obj, "created_at") and obj.created_at is None:  # type: ignore[attr-defined]
            obj.created_at = datetime.now(UTC)  # type: ignore[attr-defined]
        if hasattr(obj, "updated_at") and obj.updated_at is None:  # type: ignore[attr-defined]
            obj.updated_at = datetime.now(UTC)  # type: ignore[attr-defined]
        added.append(obj)

    db.add.side_effect = _add
    db.execute.side_effect = [
        _ScalarResult(value=0),  # _next_case_code
        _ScalarResult(value=0),  # append_timeline_event max_step
    ]

    case = create_case(
        db,
        org_id=org_id,
        actor_user_id=actor_id,
        payload=HuntCaseCreateRequest(
            title="SUSPICIOUS C2 Beacon Hunt",
            hypothesis="Check outbound DNS anomalies.",
            priority="high",
            tags=["C2", "beacon"],
        ),
    )
    assert case.case_code.startswith("TNX-HUNT-")
    assert case.case_code.endswith("-0001")
    assert case.status == "open"
    assert case.tags == ["C2", "beacon"]
    timeline_events = [x for x in added if isinstance(x, HuntTimelineEvent)]
    assert len(timeline_events) == 1
    assert timeline_events[0].step_number == 1
    assert timeline_events[0].event_type == "case_created"

    # Close case -> step 2 + closed_at set
    db.execute.side_effect = [_ScalarResult(value=1)]
    updated = update_case(
        db,
        case=case,
        actor_user_id=actor_id,
        payload=HuntCaseUpdateRequest(
            status="closed", is_preserved=True, retention_hold_reason="Hold"
        ),
    )
    assert updated.status == "closed"
    assert updated.closed_at is not None
    assert updated.is_preserved is True
    assert updated.preserved_by_user_id == actor_id

    # Reopen -> closed_at cleared
    db.execute.side_effect = [_ScalarResult(value=2)]
    reopened = update_case(
        db,
        case=case,
        actor_user_id=actor_id,
        payload=HuntCaseUpdateRequest(status="active"),
    )
    assert reopened.status == "active"
    assert reopened.closed_at is None

    # Clone preserves nodes/edges with new IDs and records cloned_from_case_id
    n1 = HuntNode(
        id=uuid4(),
        organization_id=org_id,
        case_id=case.id,
        node_type="domain",
        node_key="domain:evil[.]example",
        label="evil[.]example",
        source_name="Analyst",
        confidence=70,
        epistemic_label="source_claim",
    )
    n2 = HuntNode(
        id=uuid4(),
        organization_id=org_id,
        case_id=case.id,
        node_type="ip",
        node_key="ip:198[.]51[.]100[.]5",
        label="198[.]51[.]100[.]5",
        source_name="M22:dns_doh",
        confidence=65,
        epistemic_label="source_claim",
    )
    e1 = HuntEdge(
        id=uuid4(),
        organization_id=org_id,
        case_id=case.id,
        source_node_id=n1.id,
        target_node_id=n2.id,
        relation_type="resolves_to",
        is_hypothesis=False,
        source_name="M22:dns_doh",
        confidence=65,
        epistemic_label="source_claim",
    )
    db.execute.side_effect = [
        _ScalarResult(value=1),  # _next_case_code
        _ScalarResult(rows=[n1, n2]),
        _ScalarResult(rows=[e1]),
        _ScalarResult(value=0),  # timeline max_step on cloned case
    ]
    cloned = clone_case(db, case=case, actor_user_id=actor_id)
    assert cloned.cloned_from_case_id == case.id
    assert cloned.case_code.endswith("-0002")
    assert cloned.status == "open"
    copied_edges = [x for x in added if isinstance(x, HuntEdge)]
    assert len(copied_edges) == 1
    assert copied_edges[0].source_node_id != n1.id


def test_local_pivot_enrichment_risk_and_unavailable_semantics() -> None:
    org_id = uuid4()
    case_id = uuid4()
    actor_id = uuid4()
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="domain",
        raw_value="c2.example.test",
        normalized_value="c2.example.test",
        defanged_value="c2[.]example[.]test",
        source_name="Internal Feed",
        epistemic_label="source_claim",
    )
    node = HuntNode(
        id=uuid4(),
        organization_id=org_id,
        case_id=case_id,
        node_type="ioc",
        node_key=f"ioc:{ioc.id}",
        label="c2[.]example[.]test",
        defanged_value="c2[.]example[.]test",
        ioc_id=ioc.id,
        source_name="Internal Feed",
        confidence=70,
        epistemic_label="source_claim",
        node_metadata={},
    )
    added: list[object] = []
    db = MagicMock()

    def _add(obj: object) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()  # type: ignore[attr-defined]
        added.append(obj)

    db.add.side_effect = _add

    # Case 1: missing enrichment & risk -> pivot_unavailable, NEVER assumed benign
    db.execute.side_effect = [
        _ScalarResult(value=ioc),
        _ScalarResult(rows=[]),
        _ScalarResult(value=None),  # no M23 risk
        _ScalarResult(value=1),  # max_step
    ]
    res_unavail = execute_local_pivot(
        db, org_id=org_id, case_id=case_id, actor_user_id=actor_id, node=node
    )
    assert res_unavail["status"] == "pivot_unavailable"
    assert res_unavail["nodes_created"] == 0
    assert any("not assumed benign" in str(n) for n in res_unavail["unavailable_notes"])  # type: ignore[union-attr]

    # Case 2: M22 enrichment + M23 risk -> creates IP + ASN nodes & edges, attaches risk metadata
    enr = IOCEnrichmentRecord(
        id=uuid4(),
        organization_id=org_id,
        ioc_id=ioc.id,
        provider="dns_doh",
        lookup_target="c2.example.test",
        status="ok",
        normalized_data={"resolved_ips": ["203.0.113.10"], "asn": "AS64500"},
        queried_at=datetime.now(UTC),
    )
    risk = IOCRiskAssessment(
        id=uuid4(),
        organization_id=org_id,
        ioc_id=ioc.id,
        risk_band="high",
        risk_score=78,
        assessed_at=datetime.now(UTC),
    )
    db.execute.side_effect = [
        _ScalarResult(value=ioc),
        _ScalarResult(rows=[enr]),
        _ScalarResult(value=None),  # ip node not exists
        _ScalarResult(value=None),  # resolves_to edge not exists
        _ScalarResult(value=None),  # asn node not exists
        _ScalarResult(value=None),  # hosted_in_asn edge not exists
        _ScalarResult(value=risk),
        _ScalarResult(value=2),  # max_step
    ]
    res_ok = execute_local_pivot(
        db, org_id=org_id, case_id=case_id, actor_user_id=actor_id, node=node
    )
    assert res_ok["status"] == "pivot_executed"
    assert res_ok["nodes_created"] == 2
    assert res_ok["edges_created"] == 2
    assert node.node_metadata["risk_band"] == "high"
    assert node.node_metadata["risk_score"] == 78

    # Case 3: Campaign -> CVE -> CERT-In link chain
    camp = Campaign(
        id=uuid4(),
        organization_id=org_id,
        name="Operation Sample",
        slug="operation-sample",
        cve_ids=["CVE-2026-1234"],
        epistemic_label="analyst_assessment",
    )
    camp_node = HuntNode(
        id=uuid4(),
        organization_id=org_id,
        case_id=case_id,
        node_type="campaign",
        node_key=f"campaign:{camp.id}",
        label=camp.name,
        campaign_id=camp.id,
        source_name="M26",
        confidence=60,
        epistemic_label="analyst_assessment",
    )
    adv = CertInAdvisory(
        id=uuid4(),
        organization_id=org_id,
        advisory_id="CIVN-2026-0099",
        advisory_type="vulnerability_note",
        severity="high",
        title="Sample Advisory",
        original_url="https://www.cert-in.org.in/example",
        cve_ids=["CVE-2026-1234"],
        collected_at=datetime.now(UTC),
    )
    vuln_obj = SimpleNamespace(id=uuid4(), cve_id="CVE-2026-1234")
    db.execute.side_effect = [
        _ScalarResult(value=camp),
        _ScalarResult(value=vuln_obj),
        _ScalarResult(value=None),  # cve node missing
        _ScalarResult(value=None),  # edge missing
        _ScalarResult(value=3),
    ]
    res_camp = execute_local_pivot(
        db, org_id=org_id, case_id=case_id, actor_user_id=actor_id, node=camp_node
    )
    assert res_camp["status"] == "pivot_executed"
    assert res_camp["nodes_created"] == 1

    vuln_node = HuntNode(
        id=uuid4(),
        organization_id=org_id,
        case_id=case_id,
        node_type="vulnerability",
        node_key="cve:CVE-2026-1234",
        label="CVE-2026-1234",
        vulnerability_id=vuln_obj.id,
        source_name="M27",
        confidence=70,
        epistemic_label="source_claim",
    )
    db.execute.side_effect = [
        _ScalarResult(value=vuln_obj),
        _ScalarResult(rows=[adv]),
        _ScalarResult(value=None),
        _ScalarResult(value=None),
        _ScalarResult(value=4),
    ]
    res_vuln = execute_local_pivot(
        db, org_id=org_id, case_id=case_id, actor_user_id=actor_id, node=vuln_node
    )
    assert res_vuln["status"] == "pivot_executed"
    assert res_vuln["nodes_created"] == 1


def test_manual_pivot_self_loop_ssrf_and_replay_determinism() -> None:
    org_id = uuid4()
    actor_id = uuid4()
    case = HuntCase(
        id=uuid4(),
        organization_id=org_id,
        case_code="TNX-HUNT-2026-0001",
        title="Manual Pivot Hunt",
        status="open",
        priority="medium",
        classification="tlp_amber",
    )
    src_id = uuid4()
    db = MagicMock()
    added: list[object] = []

    def _add(obj: object) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()  # type: ignore[attr-defined]
        added.append(obj)

    db.add.side_effect = _add
    db.execute.side_effect = [
        _ScalarResult(value=None),  # node_key does not exist
        _ScalarResult(value=1),  # max_step
    ]

    node = add_node(
        db,
        case=case,
        actor_user_id=actor_id,
        payload=HuntNodeCreateRequest(
            node_type="domain",
            label="pivot.bad.test",
            source_name="Analyst Observation",
            epistemic_label="hypothesis",
            is_manual_pivot=True,
            connect_from_node_id=str(src_id),
            relation_type="analyst_hypothesis",
        ),
    )
    assert node.defanged_value == "pivot[.]bad[.]test"
    edges = [x for x in added if isinstance(x, HuntEdge)]
    assert len(edges) == 1
    assert edges[0].is_hypothesis is True

    # Self-loop edge rejected with 422
    with pytest.raises(Exception) as exc_loop:
        add_edge(
            db,
            case=case,
            actor_user_id=actor_id,
            payload=HuntEdgeCreateRequest(
                source_node_id=str(src_id),
                target_node_id=str(src_id),
                relation_type="references",
                source_name="Test",
            ),
        )
    assert getattr(exc_loop.value, "status_code", None) == 422

    # SSRF private IP blocked with 422
    with pytest.raises(Exception) as exc_ssrf:
        add_node(
            db,
            case=case,
            actor_user_id=actor_id,
            payload=HuntNodeCreateRequest(
                node_type="domain",
                label="ssrf.test",
                source_name="Analyst",
                reference_url="http://127.0.0.1/internal",
            ),
        )
    assert getattr(exc_ssrf.value, "status_code", None) == 422

    # Deterministic replay step counts
    now = datetime.now(UTC)
    ev1 = HuntTimelineEvent(
        step_number=1,
        event_type="case_created",
        title="Opened",
        occurred_at=now,
        epistemic_label="observed_fact",
        payload={},
    )
    ev2 = HuntTimelineEvent(
        step_number=2,
        event_type="pivot_manual",
        title="Manual pivot",
        occurred_at=now + timedelta(seconds=5),
        epistemic_label="hypothesis",
        payload={},
    )
    ev3 = HuntTimelineEvent(
        step_number=3,
        event_type="pivot_executed",
        title="Local pivot",
        occurred_at=now + timedelta(seconds=10),
        epistemic_label="observed_fact",
        payload={"nodes_created": 2, "edges_created": 2},
    )
    steps_a = build_replay_steps([ev3, ev1, ev2])
    steps_b = build_replay_steps([ev1, ev2, ev3])
    assert steps_a == steps_b
    assert [s["step_number"] for s in steps_a] == [1, 2, 3]
    assert steps_a[-1]["node_count_at_step"] == 3
    assert steps_a[-1]["edge_count_at_step"] == 2


def test_hunt_case_to_m36_report_autopopulate_bridge() -> None:
    org_id = uuid4()
    case = HuntCase(
        id=uuid4(),
        organization_id=org_id,
        case_code="TNX-HUNT-2026-0042",
        title="Ransomware Staging Investigation",
        hypothesis="Possible staging infrastructure cluster.",
        status="active",
        priority="high",
        classification="tlp_amber",
    )
    n1 = HuntNode(
        id=uuid4(),
        organization_id=org_id,
        case_id=case.id,
        node_type="domain",
        node_key="domain:stage[.]example",
        label="stage[.]example",
        defanged_value="stage[.]example",
        source_name="Internal Feed",
        confidence=70,
        epistemic_label="source_claim",
    )
    n2 = HuntNode(
        id=uuid4(),
        organization_id=org_id,
        case_id=case.id,
        node_type="ip",
        node_key="ip:198[.]51[.]100[.]9",
        label="198[.]51[.]100[.]9",
        defanged_value="198[.]51[.]100[.]9",
        source_name="Analyst",
        confidence=40,
        epistemic_label="hypothesis",
    )
    e1 = HuntEdge(
        id=uuid4(),
        organization_id=org_id,
        case_id=case.id,
        source_node_id=n1.id,
        target_node_id=n2.id,
        relation_type="analyst_hypothesis",
        is_hypothesis=True,
        source_name="Analyst",
        confidence=40,
        epistemic_label="hypothesis",
    )
    ev1 = HuntEvidence(
        id=uuid4(),
        organization_id=org_id,
        case_id=case.id,
        title="DNS Telemetry Snapshot",
        collection_method="manual_pivot",
        source_name="Analyst",
        defanged_indicator="stage[.]example",
        summary="Observed DNS lookup during hunt.",
        collected_at=datetime.now(UTC),
        confidence=60,
        epistemic_label="source_claim",
        is_preserved=True,
    )
    db = MagicMock()
    db.execute.side_effect = [
        _ScalarResult(value=case),
        _ScalarResult(rows=[n1, n2]),
        _ScalarResult(rows=[e1]),
        _ScalarResult(rows=[ev1]),
    ]
    title, sections, evidence = assemble_from_context(
        db,
        org_id=org_id,
        template=get_template("threat_hunting_detection"),
        context_type="hunt_case",
        context_id=case.id,
        fallback_title=None,
    )
    joined_text = f"{title}\n" + "\n".join(str(s.get("body", "")) for s in sections)
    assert "TNX-HUNT-2026-0042" in joined_text
    assert "stage[.]example" in joined_text
    assert "HYPOTHESIS" in joined_text
    assert len(evidence) >= 1
    assert evidence[0]["citation_key"] == "E-01"


def test_retention_policies_default_48h_and_dry_run_skips_preserved() -> None:
    org_id = uuid4()
    actor_id = uuid4()
    db = MagicMock()

    # Defaults include 48h transient_noise
    db.execute.return_value = _ScalarResult(rows=[])
    defaults = list_or_default_policies(db, org_id)
    assert dict(DEFAULT_POLICIES)["transient_noise"] == 48
    tn = next(p for p in defaults if p["data_class"] == "transient_noise")
    assert tn["retention_hours"] == 48
    assert tn["is_default"] is True

    # Dry-run skips preserved bookmarks, report-linked bookmarks, preserved cases & evidence
    past = datetime.now(UTC) - timedelta(days=5)
    linked_intel_id = uuid4()
    bm_eligible = IntelligenceBookmark(
        id=uuid4(),
        organization_id=org_id,
        record_type="intel_item",
        intel_item_id=uuid4(),
        title_snapshot="Old unpreserved",
        source_name_snapshot="RSS",
        original_url_snapshot="https://example.com/1",
        collected_at_snapshot=past,
        is_preserved=False,
        expires_at=past,
    )
    bm_preserved = IntelligenceBookmark(
        id=uuid4(),
        organization_id=org_id,
        record_type="intel_item",
        intel_item_id=uuid4(),
        title_snapshot="Held bookmark",
        source_name_snapshot="RSS",
        original_url_snapshot="https://example.com/2",
        collected_at_snapshot=past,
        is_preserved=True,
        expires_at=past,
    )
    bm_report_ref = IntelligenceBookmark(
        id=uuid4(),
        organization_id=org_id,
        record_type="intel_item",
        intel_item_id=linked_intel_id,
        title_snapshot="Report-linked bookmark",
        source_name_snapshot="RSS",
        original_url_snapshot="https://example.com/3",
        collected_at_snapshot=past,
        is_preserved=False,
        expires_at=past,
    )
    held_case = HuntCase(
        id=uuid4(),
        organization_id=org_id,
        case_code="TNX-HUNT-2026-0009",
        title="Held case",
        is_preserved=True,
    )
    held_ev = HuntEvidence(
        id=uuid4(),
        organization_id=org_id,
        case_id=held_case.id,
        title="Held evidence",
        source_name="Analyst",
        summary="Important",
        collected_at=past,
        is_preserved=True,
    )
    report_link = SimpleNamespace(intelligence_item_id=linked_intel_id, certin_advisory_id=None)

    db.execute.side_effect = [
        _ScalarResult(rows=[bm_eligible, bm_preserved, bm_report_ref]),
        _ScalarResult(rows=[report_link]),
        _ScalarResult(rows=[held_case]),
        _ScalarResult(rows=[held_ev]),
    ]
    res = run_retention_dry_run(db, org_id=org_id, actor_user_id=actor_id)
    assert res["dry_run"] is True
    assert res["deleted_count"] == 0
    assert res["eligible_bookmarks"] == 1
    assert res["protected_skipped"] == 4  # 1 preserved bm + 1 report-linked bm + 1 case + 1 ev


def test_rbac_csrf_and_retention_admin_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hunting_router, "set_tenant_context", lambda *_a, **_kw: None)

    # Viewer cannot mutate hunt cases
    viewer_client, _, _ = _build_client("viewer", with_csrf_override=True)
    r_viewer = viewer_client.post("/api/v1/hunting/cases", json={"title": "Blocked"})
    assert r_viewer.status_code == 403

    # Analyst cannot read or trigger admin-only retention policies/dry-run
    analyst_client, _, _ = _build_client("analyst", with_csrf_override=True)
    assert analyst_client.get("/api/v1/hunting/retention/policies").status_code == 403
    assert analyst_client.post("/api/v1/hunting/retention/dry-run").status_code == 403

    # Analyst without CSRF override is blocked on state-changing routes
    nocsrf_client, _, _ = _build_client("analyst", with_csrf_override=False)
    r_nocsrf = nocsrf_client.post("/api/v1/hunting/cases", json={"title": "No CSRF"})
    assert r_nocsrf.status_code == 403

    # Admin can access retention policy update with CSRF
    admin_client, admin_user, admin_db = _build_client("admin", with_csrf_override=True)
    policy_row = RetentionPolicy(
        organization_id=admin_user.organization_id,
        data_class="transient_noise",
        retention_hours=72,
        auto_cleanup_enabled=False,
        protect_case_evidence=True,
        protect_report_linked=True,
    )
    admin_db.execute.return_value = _ScalarResult(value=policy_row)
    r_admin = admin_client.patch(
        "/api/v1/hunting/retention/policies/transient_noise",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"retention_hours": 72, "auto_cleanup_enabled": False},
    )
    assert r_admin.status_code == 200
    assert r_admin.json()["retention_hours"] == 72
