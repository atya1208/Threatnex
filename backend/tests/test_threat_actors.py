from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseHealthResult, DatabaseManager
from app.db.models import (
    IOC,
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
from app.modules.threat_actors.schemas import (
    EvidenceCreateRequest,
    ThreatActorCreateRequest,
    ThreatActorUpdateRequest,
)
from app.modules.threat_actors.service import (
    add_actor_evidence,
    create_threat_actor,
    normalize_slug,
    update_threat_actor,
    validate_mitre_techniques,
)

ta_router = importlib.import_module("app.modules.threat_actors.router")
ta_service = importlib.import_module("app.modules.threat_actors.service")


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


def test_slug_and_mitre_technique_validation() -> None:
    assert normalize_slug("  APT-28 / Fancy Bear!  ") == "apt-28-fancy-bear"
    assert validate_mitre_techniques(["t1566.001", "T1059", "t1566.001"]) == [
        "T1566.001",
        "T1059",
    ]
    with pytest.raises(ValueError, match="Invalid MITRE ATT&CK"):
        validate_mitre_techniques(["TA0001"])
    with pytest.raises(ValueError, match="alphanumeric"):
        normalize_slug("!!!")


def test_create_duplicate_409_update_and_shared_rbac(monkeypatch: pytest.MonkeyPatch) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(ta_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw))
    org_id = uuid4()
    user_id = uuid4()

    # Analyst cannot create shared actor
    fake_db = MagicMock()
    with pytest.raises(HTTPException) as exc:
        create_threat_actor(
            fake_db,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="analyst",
            payload=ThreatActorCreateRequest(name="Shared Group", is_shared=True),
        )
    assert exc.value.status_code == 403

    # Duplicate slug -> 409
    existing = ThreatActor(
        id=uuid4(),
        organization_id=org_id,
        name="Unit 42 Test",
        slug="unit-42-test",
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = existing
    with pytest.raises(HTTPException) as dup:
        create_threat_actor(
            fake_db,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="analyst",
            payload=ThreatActorCreateRequest(name="Unit 42 Test"),
        )
    assert dup.value.status_code == 409

    # Create succeeds & normalizes aliases/techniques
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    created = create_threat_actor(
        fake_db,
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="analyst",
        payload=ThreatActorCreateRequest(
            name="Volt Example",
            aliases=["Bronze", "bronze", "Shadow"],
            mitre_techniques=["t1059.001", "T1566"],
            target_sectors=["Energy", "energy"],
            target_regions=["South Asia"],
            actor_type="nation_state",
            primary_motivation="espionage",
            activity_status="active",
            attribution_confidence=72,
        ),
    )
    assert created.slug == "volt-example"
    assert created.aliases == ["Bronze", "Shadow"]
    assert created.mitre_techniques == ["T1059.001", "T1566"]
    assert created.target_sectors == ["Energy"]
    assert audit_calls[-1]["action"] == "threat_actor.created"

    # Update org actor
    updated = update_threat_actor(
        fake_db,
        row=created,
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="analyst",
        payload=ThreatActorUpdateRequest(activity_status="dormant"),
    )
    assert updated.activity_status == "dormant"
    assert audit_calls[-1]["action"] == "threat_actor.updated"


def test_evidence_no_leak_scoping_and_ssrf_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(ta_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw))
    org_id = uuid4()
    user_id = uuid4()
    shared_actor = ThreatActor(
        id=uuid4(),
        organization_id=None,
        name="Global APT",
        slug="global-apt",
    )
    org_ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="93.184.216.34",
        normalized_value="93.184.216.34",
        defanged_value="93[.]184[.]216[.]34",
        source_name="SOC",
    )

    fake_db = MagicMock()
    # SSRF rejection on source_reference_url
    with pytest.raises(HTTPException) as ssrf_exc:
        add_actor_evidence(
            fake_db,
            actor=shared_actor,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="admin",
            payload=EvidenceCreateRequest(
                evidence_type="external_report",
                source_name="Bad URL",
                source_reference_url="http://169.254.169.254/latest/meta-data",
                summary="SSRF test",
            ),
        )
    assert ssrf_exc.value.status_code == 422

    # Linking org IOC to shared actor MUST force organization_id=org_id even if is_shared=True!
    fake_db.execute.return_value.scalar_one_or_none.return_value = org_ioc
    ev = add_actor_evidence(
        fake_db,
        actor=shared_actor,
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="admin",
        payload=EvidenceCreateRequest(
            evidence_type="ioc_link",
            ioc_id=str(org_ioc.id),
            source_name="Internal SOC",
            summary="Observed C2 IP in org telemetry",
            is_shared=True,
        ),
    )
    assert ev.organization_id == org_id
    assert audit_calls[-1]["action"] == "threat_actor.evidence_added"
    assert audit_calls[-1]["details"]["scoped_org_private"] is True  # type: ignore[index]


def test_threat_actor_endpoints_search_rbac_csrf_and_no_evidence_notice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ta_router, "set_tenant_context", lambda *_a, **_kw: None)

    viewer_client, viewer, _ = _build_client("viewer")
    assert (
        viewer_client.post(
            "/api/v1/threat-actors",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"name": "Nope"},
        ).status_code
        == 403
    )

    # Detail endpoint returns limitation notice when 0 evidence records
    now = datetime.now(UTC)
    actor = ThreatActor(
        id=uuid4(),
        organization_id=viewer.organization_id,
        name="Silent Lynx",
        slug="silent-lynx",
        aliases=["GhostLynx"],
        actor_type="cybercrime",
        sophistication="intermediate",
        primary_motivation="financial",
        target_sectors=["Finance"],
        target_regions=["India"],
        mitre_techniques=["T1566.001"],
        activity_status="active",
        attribution_confidence=55,
        epistemic_label="analyst_assessment",
        classification="tlp_amber",
        created_at=now,
        updated_at=now,
    )
    fake_db = MagicMock()
    fake_db.execute.side_effect = [
        MagicMock(scalars=lambda: MagicMock(all=lambda: [actor])),
        MagicMock(scalars=lambda: MagicMock(all=lambda: [])),
    ]
    viewer_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    list_resp = viewer_client.get(
        "/api/v1/threat-actors?search=ghostlynx&mitre_technique=T1566.001&target_region=india"
    )
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1
    assert list_resp.json()["facets"]["by_actor_type"]["cybercrime"] == 1

    fake_db.execute.side_effect = [
        MagicMock(scalar_one_or_none=lambda: actor),
        MagicMock(scalars=lambda: MagicMock(all=lambda: [])),
    ]
    det_resp = viewer_client.get(f"/api/v1/threat-actors/{actor.id}")
    assert det_resp.status_code == 200
    assert det_resp.json()["has_attribution_evidence"] is False
    assert "No provenance-backed attribution evidence" in (
        det_resp.json()["attribution_limitation_notice"] or ""
    )

    # Missing CSRF blocked for analyst
    analyst_client, analyst, sess = _build_client("analyst")
    assert analyst_client.post("/api/v1/threat-actors", json={"name": "Test"}).status_code == 403
    analyst_client.app.dependency_overrides[require_csrf] = lambda: (sess, analyst)  # type: ignore[attr-defined]
    bad_db = MagicMock()
    bad_db.execute.return_value.scalar_one_or_none.return_value = None
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: bad_db  # type: ignore[attr-defined]
    assert analyst_client.get(f"/api/v1/threat-actors/{uuid4()}").status_code == 404
