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
    Campaign,
    CampaignLink,
    MalwareFamily,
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
from app.modules.campaigns.schemas import (
    CampaignCreateRequest,
    CampaignLinkCreateRequest,
    CampaignUpdateRequest,
)
from app.modules.campaigns.service import (
    add_campaign_link,
    create_campaign,
    sort_campaign_timeline,
    update_campaign,
    validate_cve_ids,
)
from app.modules.security.crypto import hash_token_sha256

camp_router = importlib.import_module("app.modules.campaigns.router")
camp_service = importlib.import_module("app.modules.campaigns.service")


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


def test_campaign_validation_window_cves_mitre_and_duplicate_409(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        camp_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw)
    )
    org_id = uuid4()
    user_id = uuid4()
    fake_db = MagicMock()

    assert validate_cve_ids(["cve-2026-1234", "CVE-2026-1234"]) == ["CVE-2026-1234"]
    with pytest.raises(ValueError, match="Invalid CVE ID"):
        validate_cve_ids(["CVE-BAD"])

    # Analyst cannot create shared campaign
    with pytest.raises(HTTPException) as exc:
        create_campaign(
            fake_db,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="analyst",
            payload=CampaignCreateRequest(name="Global Op", is_shared=True),
        )
    assert exc.value.status_code == 403

    # Inverted observed window rejected
    t1 = datetime(2026, 6, 1, tzinfo=UTC)
    t0 = datetime(2026, 5, 1, tzinfo=UTC)
    with pytest.raises(HTTPException) as win_exc:
        create_campaign(
            fake_db,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="analyst",
            payload=CampaignCreateRequest(
                name="BadWindow", first_observed_at=t1, last_observed_at=t0
            ),
        )
    assert win_exc.value.status_code == 422

    # Duplicate slug -> 409
    fake_db.execute.return_value.scalar_one_or_none.return_value = Campaign(
        id=uuid4(), organization_id=org_id, name="Op Dup", slug="op-dup"
    )
    with pytest.raises(HTTPException) as dup_exc:
        create_campaign(
            fake_db,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="analyst",
            payload=CampaignCreateRequest(name="Op Dup"),
        )
    assert dup_exc.value.status_code == 409

    # Create succeeds & normalizes
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    camp = create_campaign(
        fake_db,
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="analyst",
        payload=CampaignCreateRequest(
            name="Operation Horizon",
            aliases=["OpH", "oph"],
            campaign_type="espionage",
            status="active",
            target_regions=["India"],
            cve_ids=["cve-2026-4321"],
            mitre_techniques=["t1190", "T1566.001"],
            first_observed_at=t0,
            last_observed_at=t1,
        ),
    )
    assert camp.slug == "operation-horizon"
    assert camp.aliases == ["OpH"]
    assert camp.cve_ids == ["CVE-2026-4321"]
    assert camp.mitre_techniques == ["T1190", "T1566.001"]
    assert audit_calls[-1]["action"] == "campaign.created"

    updated = update_campaign(
        fake_db,
        row=camp,
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="analyst",
        payload=CampaignUpdateRequest(status="contained"),
    )
    assert updated.status == "contained"
    assert audit_calls[-1]["action"] == "campaign.updated"


def test_campaign_timeline_ordering_no_leak_scoping_and_ssrf_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        camp_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw)
    )
    org_id = uuid4()
    user_id = uuid4()
    shared_camp = Campaign(id=uuid4(), organization_id=None, name="Global Op", slug="global-op")
    org_ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="93.184.216.34",
        normalized_value="93.184.216.34",
        defanged_value="93[.]184[.]216[.]34",
        source_name="SOC",
    )
    org_actor = ThreatActor(id=uuid4(), organization_id=org_id, name="PrivActor", slug="priv-actor")
    org_mw = MalwareFamily(id=uuid4(), organization_id=org_id, name="PrivMW", slug="priv-mw")
    fake_db = MagicMock()

    # SSRF guard on source_reference_url
    with pytest.raises(HTTPException) as ssrf_exc:
        add_campaign_link(
            fake_db,
            campaign=shared_camp,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="admin",
            payload=CampaignLinkCreateRequest(
                link_type="external_report",
                source_name="Bad",
                source_reference_url="http://169.254.169.254/latest/meta-data",
                summary="SSRF test",
            ),
        )
    assert ssrf_exc.value.status_code == 422

    # Org IOC, Org Actor, Org Malware linked to shared campaign MUST force org-private scope
    for target_obj, ltype, kw in (
        (org_ioc, "ioc_link", {"ioc_id": str(org_ioc.id)}),
        (org_actor, "threat_actor_link", {"threat_actor_id": str(org_actor.id)}),
        (org_mw, "malware_link", {"malware_id": str(org_mw.id)}),
    ):
        fake_db.execute.return_value.scalar_one_or_none.return_value = target_obj
        lnk = add_campaign_link(
            fake_db,
            campaign=shared_camp,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="admin",
            payload=CampaignLinkCreateRequest(
                link_type=ltype,  # type: ignore[arg-type]
                kill_chain_phase="initial_access",
                source_name="SOC",
                summary="Private entity link",
                is_shared=True,
                **kw,
            ),
        )
        assert lnk.organization_id == org_id
        assert audit_calls[-1]["details"]["scoped_org_private"] is True  # type: ignore[index]

    # Chronological timeline: dated ascending first, null event_at last
    d1 = datetime(2026, 1, 10, tzinfo=UTC)
    d2 = datetime(2026, 2, 10, tzinfo=UTC)
    l_none = CampaignLink(
        id=uuid4(),
        campaign_id=shared_camp.id,
        link_type="analyst_note",
        kill_chain_phase="unspecified",
        source_name="S",
        summary="Undated",
        event_at=None,
        created_at=d1,
    )
    l_late = CampaignLink(
        id=uuid4(),
        campaign_id=shared_camp.id,
        link_type="external_report",
        kill_chain_phase="impact",
        source_name="S",
        summary="Late",
        event_at=d2,
        created_at=d1,
    )
    l_early = CampaignLink(
        id=uuid4(),
        campaign_id=shared_camp.id,
        link_type="external_report",
        kill_chain_phase="initial_access",
        source_name="S",
        summary="Early",
        event_at=d1,
        created_at=d2,
    )
    ordered = sort_campaign_timeline([l_none, l_late, l_early])
    assert [x.summary for x in ordered] == ["Early", "Late", "Undated"]


def test_campaign_endpoints_filters_rbac_csrf_and_no_evidence_notice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(camp_router, "set_tenant_context", lambda *_a, **_kw: None)

    viewer_client, viewer, _ = _build_client("viewer")
    assert (
        viewer_client.post(
            "/api/v1/campaigns",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"name": "Nope"},
        ).status_code
        == 403
    )

    now = datetime.now(UTC)
    camp = Campaign(
        id=uuid4(),
        organization_id=viewer.organization_id,
        name="Operation Lotus",
        slug="operation-lotus",
        aliases=["LotusOp"],
        campaign_type="espionage",
        status="active",
        target_regions=["India"],
        cve_ids=["CVE-2026-1111"],
        mitre_techniques=["T1190"],
        confidence=72,
        epistemic_label="analyst_assessment",
        classification="tlp_amber",
        created_at=now,
        updated_at=now,
    )
    fake_db = MagicMock()
    fake_db.execute.side_effect = [
        MagicMock(scalars=lambda: MagicMock(all=lambda: [camp])),
        MagicMock(scalars=lambda: MagicMock(all=lambda: [])),
    ]
    viewer_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    list_resp = viewer_client.get(
        "/api/v1/campaigns?search=lotus&cve_id=CVE-2026-1111&mitre_technique=T1190"
    )
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1
    assert list_resp.json()["facets"]["by_region"]["India"] == 1

    fake_db.execute.side_effect = [
        MagicMock(scalar_one_or_none=lambda: camp),
        MagicMock(scalars=lambda: MagicMock(all=lambda: [])),
    ]
    det = viewer_client.get(f"/api/v1/campaigns/{camp.id}")
    assert det.status_code == 200
    assert det.json()["has_campaign_evidence"] is False
    assert "No timeline events" in (det.json()["evidence_limitation_notice"] or "")

    analyst_client, analyst, sess = _build_client("analyst")
    assert analyst_client.post("/api/v1/campaigns", json={"name": "NoCsrf"}).status_code == 403
    analyst_client.app.dependency_overrides[require_csrf] = lambda: (sess, analyst)  # type: ignore[attr-defined]
    bad_db = MagicMock()
    bad_db.execute.return_value.scalar_one_or_none.return_value = None
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: bad_db  # type: ignore[attr-defined]
    assert analyst_client.get(f"/api/v1/campaigns/{uuid4()}").status_code == 404
