from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    IOC,
    EntityCorrelation,
    HuntCase,
    HuntEdge,
    HuntNode,
    MitreTechnique,
    ThreatActor,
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
from app.modules.security.crypto import hash_token_sha256
from app.modules.threat_correlation.engine import (
    DirectEvidenceSpec,
    EntityFeatureSet,
    EntityNode,
    build_neighborhood_graph,
    compute_correlations,
    make_entity_key,
)
from app.modules.threat_correlation.schemas import (
    DERIVED_LIMITATION_NOTE,
    ManualCorrelationRequest,
)
from app.modules.threat_correlation.service import (
    create_manual_correlation,
    escalate_correlation_to_hunt,
    review_correlation,
    run_cross_entity_correlation,
)

tc_router = importlib.import_module("app.modules.threat_correlation.router")
tc_service = importlib.import_module("app.modules.threat_correlation.service")


class _Res:
    def __init__(self, value: object = None, rows: list[object] | None = None) -> None:
        self._value = value
        self._rows = rows if rows is not None else []

    def scalar_one(self) -> object:
        return self._value

    def scalar_one_or_none(self) -> object:
        return self._value

    def first(self) -> object:
        return self._rows[0] if self._rows else self._value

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


def test_engine_direct_derived_canonical_ordering_and_cross_org_isolation() -> None:
    org_a = uuid4()
    org_b = uuid4()
    actor_a = EntityNode(
        "threat_actor", make_entity_key("threat_actor", uuid4()), uuid4(), "APT-A", org_a
    )
    actor_b = EntityNode(
        "threat_actor", make_entity_key("threat_actor", uuid4()), uuid4(), "APT-B", org_b
    )
    malware_s = EntityNode("malware", make_entity_key("malware", uuid4()), uuid4(), "WiperX", None)
    campaign_s = EntityNode(
        "campaign", make_entity_key("campaign", uuid4()), uuid4(), "OpWinter", None
    )
    vuln_s = EntityNode(
        "vulnerability", make_entity_key("vulnerability", uuid4()), uuid4(), "CVE-2026-1001", None
    )
    certin_s = EntityNode(
        "certin_advisory",
        make_entity_key("certin_advisory", uuid4()),
        uuid4(),
        "CIVN-2026-0001",
        None,
    )
    ioc_a = EntityNode(
        "ioc", make_entity_key("ioc", uuid4()), uuid4(), "198[.]51[.]100[.]10", org_a
    )
    tech_n = EntityNode(
        "mitre_technique", make_entity_key("mitre_technique", "T1059"), None, "T1059", None
    )

    direct = [
        DirectEvidenceSpec(
            left=actor_a,
            right=ioc_a,
            source_table="threat_actor_evidence",
            record_id=str(uuid4()),
            source_name="CERT-In",
            reference_url="https://www.cert-in.org.in/",
            observed_at=None,
            epistemic_label="source_claim",
            summary="Observed C2",
            score=0.92,
        ),
        DirectEvidenceSpec(
            left=actor_a,
            right=actor_b,  # Cross-org pair MUST be rejected
            source_table="campaign_links",
            record_id=str(uuid4()),
            source_name="InvalidCrossOrg",
            reference_url=None,
            observed_at=None,
            epistemic_label="source_claim",
            summary="Should drop",
            score=0.9,
        ),
        DirectEvidenceSpec(
            left=malware_s,
            right=tech_n,
            source_table="mitre_mappings",
            record_id=str(uuid4()),
            source_name="MITRE",
            reference_url=None,
            observed_at=None,
            epistemic_label="source_claim",
            summary="Uses T1059",
            score=0.91,
        ),
    ]

    features = [
        EntityFeatureSet(
            node=actor_a,
            ioc_keys={"198.51.100.10"},
            ioc_labels={"198.51.100.10": "198[.]51[.]100[.]10"},
            cve_ids={"CVE-2026-1001"},
            mitre_ids={"T1059", "T1566"},
            certin_keys={certin_s.entity_key},
        ),
        EntityFeatureSet(
            node=actor_b,  # Org B MUST never link with Org A even on shared signals
            ioc_keys={"198.51.100.10"},
            ioc_labels={"198.51.100.10": "198[.]51[.]100[.]10"},
            cve_ids={"CVE-2026-1001"},
            mitre_ids={"T1059", "T1566"},
        ),
        EntityFeatureSet(
            node=malware_s,
            ioc_keys={"198.51.100.10"},
            ioc_labels={"198.51.100.10": "198[.]51[.]100[.]10"},
            cve_ids={"CVE-2026-1001"},
            mitre_ids={"T1059", "T1566"},
            certin_keys={certin_s.entity_key},
        ),
        EntityFeatureSet(
            node=campaign_s,
            cve_ids={"CVE-2026-1001"},
            mitre_ids={"T1059", "T1566", "T1071"},
        ),
        EntityFeatureSet(node=vuln_s, cve_ids={"CVE-2026-1001"}),
    ]

    results = compute_correlations(direct_specs=direct, features=features)
    assert len(results) > 0
    for r in results:
        assert r.left.entity_key < r.right.entity_key
        assert r.left.entity_key != r.right.entity_key
        assert {r.left.entity_key, r.right.entity_key} != {
            actor_a.entity_key,
            actor_b.entity_key,
        }
        if "ioc" in (r.left.entity_type, r.right.entity_type):
            assert r.organization_id == org_a

    # Shared IOC between actor_a and malware_s is org-private & hypothesis with limitation note
    pair_am = next(
        r
        for r in results
        if {r.left.entity_key, r.right.entity_key} == {actor_a.entity_key, malware_s.entity_key}
    )
    assert pair_am.organization_id == org_a
    assert pair_am.epistemic_label == "hypothesis"
    assert pair_am.match_reasons["limitations"] == DERIVED_LIMITATION_NOTE
    assert "198[.]51[.]100[.]10" in pair_am.match_reasons["shared_iocs_defanged"]

    # Shared MITRE overlap (>=2) between malware_s and campaign_s stays shared
    pair_mc = next(
        r
        for r in results
        if {r.left.entity_key, r.right.entity_key} == {malware_s.entity_key, campaign_s.entity_key}
    )
    assert pair_mc.organization_id is None
    assert sorted(pair_mc.match_reasons["shared_mitre_ids"]) == ["T1059", "T1566"]


def test_neighborhood_bfs_depth_and_truncation_flag() -> None:
    root = "threat_actor:root"
    rows = []
    for i in range(6):
        rows.append(
            SimpleNamespace(
                id=uuid4(),
                organization_id=None,
                left_entity_key=f"malware:m{i}",
                right_entity_key=root,
                left_entity_type="malware",
                right_entity_type="threat_actor",
                left_entity_id=None,
                right_entity_id=None,
                left_label_snapshot=f"Malware-{i}",
                right_label_snapshot="RootActor",
                relation_type="shared_ioc" if i % 2 else "direct_evidence",
                correlation_score=0.9 - i * 0.05,
                review_status="auto_detected",
                epistemic_label="hypothesis" if i % 2 else "source_claim",
            )
        )
    # Depth-2 neighbor
    rows.append(
        SimpleNamespace(
            id=uuid4(),
            organization_id=None,
            left_entity_key="campaign:c1",
            right_entity_key="malware:m0",
            left_entity_type="campaign",
            right_entity_type="malware",
            left_entity_id=None,
            right_entity_id=None,
            left_label_snapshot="OpAlpha",
            right_label_snapshot="Malware-0",
            relation_type="direct_evidence",
            correlation_score=0.88,
            review_status="confirmed",
            epistemic_label="analyst_assessment",
        )
    )

    g1 = build_neighborhood_graph(root_entity_key=root, rows=rows, depth=1, max_nodes=4)
    assert g1["truncated"] is True
    assert len(g1["nodes"]) == 4
    assert all(n["depth"] <= 1 for n in g1["nodes"])

    g2 = build_neighborhood_graph(root_entity_key=root, rows=rows, depth=2, max_nodes=50)
    assert g2["truncated"] is False
    assert any(n["entity_key"] == "campaign:c1" and n["depth"] == 2 for n in g2["nodes"])
    assert any(e["is_hypothesis"] is True for e in g2["edges"])
    assert any(e["is_hypothesis"] is False for e in g2["edges"])


def test_rerun_preserves_analyst_review_and_manual_ssrf_and_no_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    org_id = uuid4()
    user_id = uuid4()
    actor = ThreatActor(id=uuid4(), organization_id=org_id, name="APT-Z", slug="apt-z")
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="203.0.113.5",
        normalized_value="203.0.113.5",
        defanged_value="203[.]0[.]113[.]5",
        source_name="Sensor",
    )
    a_key = make_entity_key("threat_actor", actor.id)
    i_key = make_entity_key("ioc", ioc.id)
    lk, rk = (a_key, i_key) if a_key < i_key else (i_key, a_key)

    existing_corr = EntityCorrelation(
        id=uuid4(),
        organization_id=org_id,
        left_entity_type="ioc" if lk == i_key else "threat_actor",
        right_entity_type="threat_actor" if lk == i_key else "ioc",
        left_entity_key=lk,
        right_entity_key=rk,
        left_entity_id=ioc.id if lk == i_key else actor.id,
        right_entity_id=actor.id if lk == i_key else ioc.id,
        left_label_snapshot=ioc.defanged_value if lk == i_key else actor.name,
        right_label_snapshot=actor.name if lk == i_key else ioc.defanged_value,
        relation_type="shared_ioc",
        correlation_score=0.75,
        match_reasons={},
        provenance_refs=[],
        review_status="confirmed",
        epistemic_label="analyst_assessment",
    )

    fake_db = MagicMock()
    audits: list[str] = []
    monkeypatch.setattr(
        tc_service,
        "record_audit_event",
        lambda _db, **kw: audits.append(kw["action"]),
    )

    # Idempotent re-run preserves confirmed + analyst_assessment
    monkeypatch.setattr(
        tc_service,
        "_collect_inputs",
        lambda *_a, **_kw: (
            [
                DirectEvidenceSpec(
                    left=EntityNode("threat_actor", a_key, actor.id, actor.name, org_id),
                    right=EntityNode("ioc", i_key, ioc.id, ioc.defanged_value, org_id),
                    source_table="threat_actor_evidence",
                    record_id=str(uuid4()),
                    source_name="CERT-In",
                    reference_url=None,
                    observed_at=None,
                    epistemic_label="source_claim",
                    summary="Direct hit",
                    score=0.90,
                )
            ],
            [],
            2,
        ),
    )
    fake_db.execute.return_value = _Res(rows=[existing_corr])
    run = run_cross_entity_correlation(
        fake_db, actor_org_id=org_id, actor_user_id=user_id, actor_role="analyst", scope="org"
    )
    assert run.links_created == 0
    assert run.links_updated == 1
    assert existing_corr.review_status == "confirmed"
    assert existing_corr.epistemic_label == "analyst_assessment"
    assert "threat_correlation.run_completed" in audits

    # SSRF block on manual reference_url
    with pytest.raises(HTTPException) as exc:
        create_manual_correlation(
            fake_db,
            payload=ManualCorrelationRequest(
                left_entity_type="ioc",
                left_target=str(ioc.id),
                right_entity_type="mitre_technique",
                right_target="T1059",
                source_name="Manual",
                summary="Link",
                reference_url="http://127.0.0.1/secret",
                is_shared=True,
            ),
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="admin",
        )
    assert exc.value.status_code == 422

    # Valid manual IOC link forces org-private even when admin requests is_shared=True
    tech = MitreTechnique(technique_id="T1059", name="Command Interpreter", organization_id=None)
    fake_db.execute.side_effect = [
        _Res(value=ioc),
        _Res(rows=[tech]),
        _Res(value=None),
    ]
    created = create_manual_correlation(
        fake_db,
        payload=ManualCorrelationRequest(
            left_entity_type="ioc",
            left_target=str(ioc.id),
            right_entity_type="mitre_technique",
            right_target="T1059",
            source_name="Internal IR",
            summary="Observed script beacon",
            is_shared=True,
        ),
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="admin",
    )
    assert created.organization_id == org_id
    assert "threat_correlation.manual_linked" in audits


def test_escalate_to_hunt_and_rbac_csrf_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    # Viewer blocked on /run
    viewer_client, _, _ = _build_client("viewer", with_csrf_override=True)
    resp = viewer_client.post(
        "/api/v1/threat-correlation/run",
        json={"scope": "org"},
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert resp.status_code == 403

    # Analyst blocked on scope="all"
    analyst_client, analyst, _ = _build_client("analyst", with_csrf_override=True)
    monkeypatch.setattr(tc_router, "set_tenant_context", lambda *_a, **_kw: None)
    resp_all = analyst_client.post(
        "/api/v1/threat-correlation/run",
        json={"scope": "all"},
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert resp_all.status_code == 403

    # Missing CSRF blocked when CSRF not overridden
    csrf_client, _, _ = _build_client("analyst", with_csrf_override=False)
    resp_csrf = csrf_client.post("/api/v1/threat-correlation/run", json={"scope": "org"})
    assert resp_csrf.status_code == 403

    # Escalate-to-hunt creates HuntCase + 2 HuntNodes + HuntEdge + timeline event
    org_id = analyst.organization_id
    assert org_id is not None
    corr = EntityCorrelation(
        id=uuid4(),
        organization_id=org_id,
        left_entity_type="mitre_technique",
        right_entity_type="threat_actor",
        left_entity_key="mitre_technique:T1059",
        right_entity_key=f"threat_actor:{uuid4()}",
        left_entity_id=None,
        right_entity_id=uuid4(),
        left_label_snapshot="T1059 — Command Interpreter",
        right_label_snapshot="APT-Test",
        relation_type="shared_mitre_overlap",
        correlation_score=0.60,
        match_reasons={},
        provenance_refs=[{"source_name": "M29 Engine"}],
        review_status="auto_detected",
        epistemic_label="hypothesis",
    )
    fake_db = MagicMock()
    added: list[object] = []
    fake_db.add.side_effect = added.append
    fake_db.execute.side_effect = [
        _Res(value=corr),
        _Res(value=0),  # next case code count
        _Res(value=0),  # append_timeline_event max step
    ]
    audits: list[str] = []
    monkeypatch.setattr(
        tc_service, "record_audit_event", lambda _db, **kw: audits.append(kw["action"])
    )
    case_id, case_code = escalate_correlation_to_hunt(
        fake_db, correlation_id=corr.id, actor_org_id=org_id, actor_user_id=analyst.id
    )
    assert case_id is not None
    assert case_code.startswith("TNX-HUNT-")
    assert any(isinstance(o, HuntCase) for o in added)
    nodes = [o for o in added if isinstance(o, HuntNode)]
    assert len(nodes) == 2
    assert any(n.node_type == "custom_artifact" for n in nodes)
    edges = [o for o in added if isinstance(o, HuntEdge)]
    assert len(edges) == 1
    assert edges[0].is_hypothesis is True
    assert "threat_correlation.escalated_to_hunt" in audits

    # Review upgrades hypothesis -> analyst_assessment
    fake_db.execute.side_effect = [_Res(value=corr)]
    reviewed = review_correlation(
        fake_db,
        correlation_id=corr.id,
        review_status="confirmed",
        actor_org_id=org_id,
        actor_user_id=analyst.id,
        actor_role="analyst",
    )
    assert reviewed.review_status == "confirmed"
    assert reviewed.epistemic_label == "analyst_assessment"
    assert "threat_correlation.reviewed" in audits
