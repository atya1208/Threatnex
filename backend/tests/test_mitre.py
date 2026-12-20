from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    IOC,
    Campaign,
    MitreMapping,
    MitreTactic,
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
from app.modules.mitre.catalog_seed import (
    CURATED_STARTER_TECHNIQUES,
    ENTERPRISE_TACTICS_V20_1,
)
from app.modules.mitre.schemas import CreateMitreMappingRequest
from app.modules.mitre.service import create_mitre_mapping, seed_starter_catalog
from app.modules.mitre.stix_importer import import_stix_bundle, import_stix_bundle_detailed
from app.modules.security.crypto import hash_token_sha256

mitre_router = importlib.import_module("app.modules.mitre.router")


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


def test_v20_1_seed_contains_15_tactics_and_ai_techniques() -> None:
    assert len(ENTERPRISE_TACTICS_V20_1) == 15
    by_id = {str(t["tactic_id"]): str(t["name"]) for t in ENTERPRISE_TACTICS_V20_1}
    assert by_id["TA0005"] == "Stealth"
    assert by_id["TA0112"] == "Defense Impairment"
    assert by_id["TA0043"] == "Reconnaissance"
    assert by_id["TA0040"] == "Impact"

    starter_ids = {str(t["technique_id"]) for t in CURATED_STARTER_TECHNIQUES}
    assert {"T1699", "T1698", "T1700", "T1685.007", "T1608.007"}.issubset(starter_ids)

    db = MagicMock()
    db.execute.side_effect = [_Res(rows=[]), _Res(rows=[])]
    tc, te, techc, teche = seed_starter_catalog(db)
    assert tc == 15
    assert te == 0
    assert techc == len(CURATED_STARTER_TECHNIQUES)
    assert teche == 0


def test_offline_stix_importer_handles_tactic_parent_sub_and_rejects_bad_payload() -> None:
    db = MagicMock()
    db.execute.side_effect = [_Res(rows=[]), _Res(rows=[])]
    bundle = {
        "type": "bundle",
        "id": "bundle--demo",
        "objects": [
            {
                "type": "x-mitre-tactic",
                "name": "Stealth",
                "x_mitre_shortname": "stealth",
                "external_references": [{"source_name": "mitre-attack", "external_id": "TA0005"}],
            },
            {
                "type": "attack-pattern",
                "name": "Masquerading",
                "x_mitre_is_subtechnique": False,
                "x_mitre_platforms": ["Linux", "Windows"],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "stealth"}],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1036",
                        "url": "https://attack.mitre.org/techniques/T1036/",
                    }
                ],
            },
            {
                "type": "attack-pattern",
                "name": "Invalid Boot or Logon Script",
                "x_mitre_is_subtechnique": True,
                "x_mitre_platforms": ["Windows"],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "stealth"}],
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1036.001"}
                ],
            },
        ],
    }
    ta, tech, sub, skipped = import_stix_bundle(
        db, bundle=bundle, domain="enterprise", attack_version="v20.1"
    )
    assert (ta, tech, sub, skipped) == (1, 1, 1, 0)

    with pytest.raises(HTTPException) as exc:
        import_stix_bundle(
            db, bundle={"type": "not-a-bundle"}, domain="enterprise", attack_version="v20.1"
        )
    assert exc.value.status_code == 422


def test_matrix_aggregates_explicit_mappings_and_entity_arrays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mitre_router, "set_tenant_context", lambda *_a, **_kw: None)
    client, user, db = _build_client("analyst")
    tac = MitreTactic(
        tactic_id="TA0002",
        domain="enterprise",
        name="Execution",
        short_name="execution",
        display_order=4,
        attack_version="v20.1",
    )
    tech = MitreTechnique(
        technique_id="T1699",
        parent_technique_id=None,
        is_subtechnique=False,
        domain="enterprise",
        name="Direct Prompt Injection",
        tactic_ids=["TA0002"],
        platforms=["SaaS"],
        is_deprecated=False,
        is_revoked=False,
        catalog_source="curated_starter",
    )
    mapping = MitreMapping(
        id=uuid4(),
        organization_id=user.organization_id,
        technique_id="T1699",
        entity_type="threat_actor",
        source_name="Internal",
        evidence_summary="Observed in report",
    )
    actor = ThreatActor(
        id=uuid4(),
        organization_id=user.organization_id,
        name="Demo APT",
        slug="demo-apt",
        mitre_techniques=["T1699"],
    )
    camp = Campaign(
        id=uuid4(),
        organization_id=user.organization_id,
        name="Demo Camp",
        slug="demo-camp",
        mitre_techniques=["T1699"],
    )
    db.execute.side_effect = [
        _Res(rows=[tac]),
        _Res(rows=[tech]),
        _Res(rows=[mapping]),
        _Res(rows=[actor]),  # ThreatActor
        _Res(rows=[]),  # MalwareFamily
        _Res(rows=[camp]),  # Campaign
        _Res(rows=[]),  # IntelligenceItem
    ]
    resp = client.get("/api/v1/mitre/matrix")
    assert resp.status_code == 200
    body = resp.json()
    assert body["catalog_scope"] == "curated_starter"
    assert body["total_mapped_techniques"] == 1
    item = body["tactics"][0]["techniques"][0]
    assert item["explicit_mapping_count"] == 1
    assert item["entity_array_count"] == 2
    assert item["total_coverage_count"] == 3


def test_no_leak_scoping_ssrf_and_rbac_on_mappings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mitre_router, "set_tenant_context", lambda *_a, **_kw: None)
    org_id = uuid4()
    admin_id = uuid4()
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="domain",
        raw_value="evil.example",
        normalized_value="evil.example",
        defanged_value="evil[.]example",
        source_name="IR",
    )
    db = MagicMock()
    db.execute.side_effect = [_Res(value=ioc), _Res(value=None)]

    # Even if admin sets is_shared=True, org-private IOC FORCES organization_id=org_id
    m = create_mitre_mapping(
        db,
        payload=CreateMitreMappingRequest(
            technique_id="T1071",
            entity_type="ioc",
            target_id=str(ioc.id),
            source_name="IR Case",
            evidence_summary="Beacon observed.",
            is_shared=True,
        ),
        actor_org_id=org_id,
        actor_user_id=admin_id,
        actor_role="admin",
    )
    assert m.organization_id == org_id

    # SSRF blocked on private IP reference URL
    with pytest.raises(HTTPException) as exc_ssrf:
        create_mitre_mapping(
            db,
            payload=CreateMitreMappingRequest(
                technique_id="T1071",
                entity_type="ioc",
                source_name="IR",
                source_reference_url="http://127.0.0.1/secret",
                evidence_summary="SSRF test",
            ),
            actor_org_id=org_id,
            actor_user_id=admin_id,
            actor_role="admin",
        )
    assert exc_ssrf.value.status_code == 422

    # RBAC: viewer 403 on mapping create; analyst 403 on seed/import
    viewer_client, _, _ = _build_client("viewer", with_csrf_override=True)
    assert (
        viewer_client.post(
            "/api/v1/mitre/mappings",
            json={
                "technique_id": "T1071",
                "entity_type": "ioc",
                "source_name": "x",
                "evidence_summary": "y",
            },
        ).status_code
        == 403
    )
    analyst_client, _, _ = _build_client("analyst", with_csrf_override=True)
    assert (
        analyst_client.post(
            "/api/v1/mitre/catalog/seed", headers={CSRF_HEADER_NAME: "valid-csrf"}
        ).status_code
        == 403
    )
    assert (
        analyst_client.post(
            "/api/v1/mitre/catalog/import",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"bundle": {"type": "bundle", "objects": []}},
        ).status_code
        == 403
    )


def test_stix_importer_detailed_version_guard_dedup_relationships_and_dry_run() -> None:
    existing_newer = MitreTechnique(
        technique_id="T1059",
        domain="enterprise",
        name="Command and Scripting Interpreter",
        tactic_ids=["TA0002"],
        platforms=["Windows"],
        attack_version="v20.1",
        catalog_source="stix_import",
        is_subtechnique=False,
        is_deprecated=False,
        is_revoked=False,
    )
    db = MagicMock()
    db.execute.side_effect = [_Res(rows=[]), _Res(rows=[existing_newer])]

    bundle = {
        "type": "bundle",
        "spec_version": "2.1",
        "id": "bundle--gap07",
        "objects": [
            {
                "type": "x-mitre-tactic",
                "id": "x-mitre-tactic--1",
                "name": "Execution",
                "x_mitre_shortname": "execution",
                "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--1",
                "name": "Old Name Should Be Skipped",
                "x_mitre_is_subtechnique": False,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            },
            # Duplicate STIX ID
            {
                "type": "attack-pattern",
                "id": "attack-pattern--1",
                "name": "Duplicate Entry",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            },
            # Valid new sub-technique with detection guidance + revoked flag
            {
                "type": "attack-pattern",
                "id": "attack-pattern--2",
                "name": "PowerShell",
                "x_mitre_is_subtechnique": True,
                "revoked": True,
                "x_mitre_deprecated": True,
                "x_mitre_detection": "Monitor Script Block Logging.",
                "x_mitre_data_sources": ["Command: Command Execution"],
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "execution"}
                ],
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1059.001"}
                ],
            },
            # Relationships: 1 valid, 1 duplicate, 1 missing target
            {
                "type": "relationship",
                "id": "relationship--1",
                "relationship_type": "subtechnique-of",
                "source_ref": "attack-pattern--2",
                "target_ref": "attack-pattern--1",
            },
            {
                "type": "relationship",
                "id": "relationship--2",
                "relationship_type": "subtechnique-of",
                "source_ref": "attack-pattern--2",
                "target_ref": "attack-pattern--1",
            },
            {
                "type": "relationship",
                "id": "relationship--3",
                "relationship_type": "uses",
                "source_ref": "attack-pattern--2",
                "target_ref": "malware--missing",
            },
            # Unsupported custom type must be reported, never silently dropped
            {"type": "x-custom-vendor-object", "id": "x-custom-vendor-object--1"},
        ],
    }

    # Older v14.0 bundle: dry_run=True -> zero db.add/flush calls!
    rep = import_stix_bundle_detailed(
        db, bundle=bundle, domain="enterprise", attack_version="v14.0", dry_run=True
    )
    assert rep.dry_run is True
    assert rep.tactics_created == 1
    assert rep.subtechniques_created == 1
    assert rep.duplicate_objects == 1
    assert rep.older_version_skipped == 1
    assert rep.revoked_count == 1
    assert rep.deprecated_count == 1
    assert rep.relationships_valid == 1
    assert rep.duplicate_relationships == 1
    assert rep.relationships_missing_target == 1
    assert rep.unsupported_object_counts == {"x-custom-vendor-object": 1}
    db.add.assert_not_called()
    db.flush.assert_not_called()

    # Reject wrong STIX spec_version
    with pytest.raises(HTTPException) as exc:
        import_stix_bundle_detailed(
            db,
            bundle={"type": "bundle", "spec_version": "2.0", "objects": []},
            domain="enterprise",
            attack_version="v20.1",
        )
    assert exc.value.status_code == 422


def test_stix_import_populates_detection_guidance_and_is_idempotent() -> None:
    db = MagicMock()
    db.execute.side_effect = [_Res(rows=[]), _Res(rows=[])]
    bundle = {
        "type": "bundle",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--guide",
                "name": "Process Injection",
                "x_mitre_detection": "Monitor CreateRemoteThread calls.",
                "x_mitre_data_sources": ["Process: OS API Execution"],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1055"}],
            }
        ],
    }
    r1 = import_stix_bundle_detailed(db, bundle=bundle, domain="enterprise", attack_version="v20.1")
    assert r1.techniques_created == 1
    added_row = db.add.call_args[0][0]
    assert "CreateRemoteThread" in added_row.detection_guidance
    assert "Process: OS API Execution" in added_row.detection_guidance

    # Re-importing exact same bundle -> unchanged_objects == 1, 0 created/updated
    db2 = MagicMock()
    db2.execute.side_effect = [_Res(rows=[]), _Res(rows=[added_row])]
    r2 = import_stix_bundle_detailed(
        db2, bundle=bundle, domain="enterprise", attack_version="v20.1"
    )
    assert r2.techniques_created == 0
    assert r2.techniques_updated == 0
    assert r2.unchanged_objects == 1
