from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    IOC,
    AuditLog,
    Campaign,
    EntityCorrelation,
    MalwareFamily,
    StixExchangeRun,
    TaxiiConnection,
    ThreatActor,
    ThreatReport,
    User,
    UserSession,
    Vulnerability,
)
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.security.crypto import hash_token_sha256
from app.modules.stix_taxii import router as stix_router
from app.modules.stix_taxii import service as stix_service
from app.modules.stix_taxii.schemas import (
    StixExportRequest,
    TaxiiConnectionCreateRequest,
)
from app.modules.stix_taxii.stix_codec import (
    _TLP_MARKING_IDS,
    parse_stix_pattern,
    serialize_bundle,
    validate_stix_bundle,
)
from app.modules.stix_taxii.taxii_client import (
    TAXII_ACCEPT,
    TaxiiClientError,
    poll_taxii_collection,
    validate_taxii_url,
)


class _ScalarRes:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)


class _ExecRes:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> _ScalarRes:
        return _ScalarRes(self._rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None


class _InMemoryStixDB:
    def __init__(self) -> None:
        self.iocs: list[IOC] = []
        self.actors: list[ThreatActor] = []
        self.malware: list[MalwareFamily] = []
        self.campaigns: list[Campaign] = []
        self.vulns: list[Vulnerability] = []
        self.corrs: list[EntityCorrelation] = []
        self.reports: list[ThreatReport] = []
        self.connections: list[TaxiiConnection] = []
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
        if isinstance(obj, IOC):
            self.iocs.append(obj)
        elif isinstance(obj, ThreatActor):
            self.actors.append(obj)
        elif isinstance(obj, MalwareFamily):
            self.malware.append(obj)
        elif isinstance(obj, Campaign):
            self.campaigns.append(obj)
        elif isinstance(obj, Vulnerability):
            self.vulns.append(obj)
        elif isinstance(obj, TaxiiConnection):
            self.connections.append(obj)
        elif isinstance(obj, StixExchangeRun):
            self.runs.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        pass

    def delete(self, obj: Any) -> None:
        if isinstance(obj, TaxiiConnection) and obj in self.connections:
            self.connections.remove(obj)

    def execute(self, stmt: Any) -> _ExecRes:
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        params = list(stmt.compile().params.values())
        uuids = [v for v in params if isinstance(v, UUID)]
        strs = [v for v in params if isinstance(v, str)]
        if entity is IOC:
            return _ExecRes([r for r in self.iocs if not uuids or r.organization_id in uuids])
        if entity is ThreatActor:
            return _ExecRes([r for r in self.actors if not uuids or r.organization_id in uuids])
        if entity is MalwareFamily:
            return _ExecRes([r for r in self.malware if not uuids or r.organization_id in uuids])
        if entity is Campaign:
            return _ExecRes([r for r in self.campaigns if not uuids or r.organization_id in uuids])
        if entity is Vulnerability:
            return _ExecRes([r for r in self.vulns if not uuids or r.organization_id in uuids])
        if entity is EntityCorrelation:
            return _ExecRes(self.corrs)
        if entity is ThreatReport:
            return _ExecRes([r for r in self.reports if not uuids or r.organization_id in uuids])
        if entity is TaxiiConnection:
            rows = list(self.connections)
            if len(uuids) >= 2:
                rows = [r for r in rows if r.id in uuids and r.organization_id in uuids]
            elif len(uuids) == 1:
                rows = [r for r in rows if r.organization_id == uuids[0] or r.id == uuids[0]]
            if strs:
                # Duplicate name check only
                rows = [r for r in rows if r.name in strs]
            return _ExecRes(rows)
        if entity is StixExchangeRun:
            return _ExecRes([r for r in self.runs if not uuids or r.organization_id in uuids])
        return _ExecRes([])


def _build_client(db: _InMemoryStixDB, *, role: str) -> tuple[TestClient, UUID, UUID]:
    oid, uid = uuid4(), uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        password_hash="x",
        role=role,
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash="h",
        csrf_token_hash=hash_token_sha256("csrf-ok"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: db
    return TestClient(app), oid, uid


def test_stix_round_trip_export_import_and_idempotency() -> None:
    db = _InMemoryStixDB()
    org_id, user_id = uuid4(), uuid4()
    now = datetime.now(UTC)
    db.iocs.append(
        IOC(
            id=uuid4(),
            organization_id=org_id,
            ioc_type="ipv4",
            raw_value="198.51.100.7",
            normalized_value="198.51.100.7",
            defanged_value="198[.]51[.]100[.]7",
            source_name="Sensor",
            classification="tlp_green",
            epistemic_label="source_claim",
            confidence=75,
            tags=["c2"],
            created_at=now,
            updated_at=now,
        )
    )
    db.actors.append(
        ThreatActor(
            id=uuid4(),
            organization_id=org_id,
            name="APT-RoundTrip",
            slug="apt-roundtrip",
            actor_type="nation_state",
            aliases=["RT-1"],
            created_at=now,
            updated_at=now,
        )
    )
    db.vulns.append(
        Vulnerability(
            id=uuid4(),
            organization_id=org_id,
            cve_id="CVE-2026-4242",
            title="Test Vuln",
            source_name="NVD",
            created_at=now,
            updated_at=now,
        )
    )

    bundle, exp_run, excluded_tlp, excluded_vis = stix_service.export_stix_bundle(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=StixExportRequest(),
    )
    assert bundle["type"] == "bundle"
    assert excluded_tlp == 0
    assert excluded_vis == 0
    # 3 entity objects + 1 deduplicated TLP:GREEN marking-definition object
    assert exp_run.objects_exported == 4
    assert any(
        o["type"] == "marking-definition" and o["name"] == "TLP:GREEN" for o in bundle["objects"]
    )
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert parse_stix_pattern(ind["pattern"]) == ("ipv4", "198.51.100.7")

    # Import into a fresh org (cross-org isolation; marking-definition is skipped as non-entity)
    org_b = uuid4()
    bundle["objects"].append({"type": "x-unsupported-custom", "id": "x-unsupported-custom--1"})
    imp_run, imp_by, skip_by = stix_service.import_stix_bundle(
        db,  # type: ignore[arg-type]
        org_id=org_b,
        actor_user_id=user_id,
        bundle=bundle,
        source_name="Partner Feed",
    )
    assert imp_run.objects_imported == 3
    assert imp_run.objects_skipped == 2
    assert imp_by == {"indicator": 1, "threat-actor": 1, "vulnerability": 1}
    assert skip_by == {"marking-definition": 1, "x-unsupported-custom": 1}

    # Second import into org_b skips all duplicates idempotently
    imp_run2, _, _ = stix_service.import_stix_bundle(
        db,  # type: ignore[arg-type]
        org_id=org_b,
        actor_user_id=user_id,
        bundle=bundle,
        source_name="Partner Feed",
    )
    assert imp_run2.objects_imported == 0
    assert imp_run2.objects_skipped == 5


def test_stix_rejects_malformed_bundle_and_serialize_empty() -> None:
    with pytest.raises(ValueError):
        validate_stix_bundle({"type": "indicator"})
    with pytest.raises(ValueError):
        validate_stix_bundle("not-an-object")
    empty = serialize_bundle(
        iocs=[],
        actors=[],
        malware=[],
        campaigns=[],
        vulnerabilities=[],
        correlations=[],
        reports=[],
    )
    assert empty["type"] == "bundle" and empty["objects"] == []


def test_taxii_mock_poll_ssrf_and_env_var_hygiene(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad_secret in ("sk-live-secret123456", "lowercase_var"):
        with pytest.raises(ValueError):
            TaxiiConnectionCreateRequest(
                name="Bad",
                api_root_url="https://taxii.example.org/api2",
                collection_id="col-1",
                auth_mode="bearer_env",
                secret_env_var_name=bad_secret,
            )

    for bad_url in ("http://taxii.example.org/api2", "https://127.0.0.1/api2"):
        with pytest.raises(ValueError):
            validate_taxii_url(bad_url)

    monkeypatch.setenv("TAXII_TEST_TOKEN", "fake-taxii-bearer-xyz")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Accept") == TAXII_ACCEPT
        assert request.headers.get("Authorization") == "Bearer fake-taxii-bearer-xyz"
        return httpx.Response(
            200,
            json={
                "more": False,
                "objects": [
                    {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": "indicator--11111111-1111-4111-8111-111111111111",
                        "pattern": "[domain-name:value = 'bad-taxii.example.org']",
                        "pattern_type": "stix",
                    }
                ],
            },
        )

    db = _InMemoryStixDB()
    org_id, user_id = uuid4(), uuid4()
    conn = stix_service.create_taxii_connection(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=TaxiiConnectionCreateRequest(
            name="Mock TAXII",
            api_root_url="https://taxii.example.org/api2",
            collection_id="col-1",
            auth_mode="bearer_env",
            secret_env_var_name="TAXII_TEST_TOKEN",
            is_enabled=True,
        ),
    )
    run, imp_by, _ = stix_service.poll_connection_and_import(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        connection_id=conn.id,
        transport=httpx.MockTransport(handler),
    )
    assert run.direction == "taxii_poll"
    assert run.objects_imported == 1
    assert imp_by == {"indicator": 1}
    assert conn.last_status == "ok"
    assert conn.last_added_after is not None
    assert "fake-taxii-bearer-xyz" not in str(db.audits)

    with pytest.raises(TaxiiClientError):
        poll_taxii_collection(
            api_root_url="http://insecure.example.org",
            collection_id="col-1",
            auth_mode="none",
            secret_env_var_name=None,
            transport=httpx.MockTransport(handler),
        )


def test_rbac_csrf_and_cross_org_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _InMemoryStixDB()
    monkeypatch.setattr(stix_router, "set_tenant_context", lambda *_a, **_kw: None)

    viewer_client, _, _ = _build_client(db, role="viewer")
    assert (
        viewer_client.post(
            "/api/v1/stix-taxii/import",
            json={"bundle": {"type": "bundle", "objects": []}},
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 403
    )

    analyst_client, _, _ = _build_client(db, role="analyst")
    assert (
        analyst_client.post(
            "/api/v1/stix-taxii/connections",
            json={
                "name": "NoAdmin",
                "api_root_url": "https://taxii.example.org/api2",
                "collection_id": "c1",
            },
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 403
    )
    # Missing CSRF blocked on import
    assert (
        analyst_client.post(
            "/api/v1/stix-taxii/import",
            json={"bundle": {"type": "bundle", "objects": []}},
        ).status_code
        == 403
    )

    # Non-bundle payload -> 422
    with pytest.raises(HTTPException) as exc422:
        stix_service.import_stix_bundle(
            db,  # type: ignore[arg-type]
            org_id=uuid4(),
            actor_user_id=uuid4(),
            bundle={"type": "report"},
            source_name="Bad",
        )
    assert exc422.value.status_code == 422


def test_v141_export_viewer_csrf_tlp_gates_visibility_and_markings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryStixDB()
    monkeypatch.setattr(stix_router, "set_tenant_context", lambda *_a, **_kw: None)

    # 1. Viewer blocked (403) on export and connections mutations.
    viewer_client, _, _ = _build_client(db, role="viewer")
    assert (
        viewer_client.post(
            "/api/v1/stix-taxii/export",
            json={"entity_types": ["indicator"]},
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 403
    )
    assert (
        viewer_client.post(
            "/api/v1/stix-taxii/connections",
            json={
                "name": "NoViewer",
                "api_root_url": "https://taxii.example.org/api2",
                "collection_id": "c1",
            },
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 403
    )

    # 2. Analyst blocked without CSRF on export, and explicit include_red=true -> 403.
    analyst_client, org_id, analyst_uid = _build_client(db, role="analyst")
    assert (
        analyst_client.post(
            "/api/v1/stix-taxii/export",
            json={"entity_types": ["indicator"]},
        ).status_code
        == 403
    )
    assert (
        analyst_client.post(
            "/api/v1/stix-taxii/export",
            json={"entity_types": ["indicator"], "include_red": True},
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 403
    )

    # 3. TLP:RED hard-excluded, TLP:AMBER excluded by default, private record excluded.
    now = datetime.now(UTC)
    other_uid = uuid4()
    db.iocs.extend(
        [
            IOC(
                id=uuid4(),
                organization_id=org_id,
                ioc_type="ipv4",
                raw_value="198.51.100.10",
                normalized_value="198.51.100.10",
                defanged_value="198[.]51[.]100[.]10",
                source_name="Public",
                classification="tlp_green",
                epistemic_label="source_claim",
                created_at=now,
                updated_at=now,
            ),
            IOC(
                id=uuid4(),
                organization_id=org_id,
                ioc_type="ipv4",
                raw_value="198.51.100.11",
                normalized_value="198.51.100.11",
                defanged_value="198[.]51[.]100[.]11",
                source_name="Partner",
                classification="tlp_amber",
                epistemic_label="source_claim",
                created_at=now,
                updated_at=now,
            ),
            IOC(
                id=uuid4(),
                organization_id=org_id,
                ioc_type="ipv4",
                raw_value="198.51.100.12",
                normalized_value="198.51.100.12",
                defanged_value="198[.]51[.]100[.]12",
                source_name="PartnerStrict",
                classification="tlp_amber_strict",
                epistemic_label="source_claim",
                created_at=now,
                updated_at=now,
            ),
            IOC(
                id=uuid4(),
                organization_id=org_id,
                ioc_type="ipv4",
                raw_value="198.51.100.13",
                normalized_value="198.51.100.13",
                defanged_value="198[.]51[.]100[.]13",
                source_name="Restricted",
                classification="tlp_red",
                epistemic_label="source_claim",
                created_at=now,
                updated_at=now,
            ),
        ]
    )
    private_report = ThreatReport(
        id=uuid4(),
        organization_id=org_id,
        title="Private Draft",
        author_user_id=other_uid,
        classification="tlp_green",
        created_at=now,
        updated_at=now,
    )
    private_report.visibility = "private"  # type: ignore[attr-defined]
    db.reports.append(private_report)

    analyst_user = User(
        id=analyst_uid,
        organization_id=org_id,
        email="analyst@threatnex.local",
        display_name="Analyst",
        password_hash="x",
        role="analyst",
        is_active=True,
    )

    bundle_default, _run, ex_tlp, ex_vis = stix_service.export_stix_bundle(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=analyst_uid,
        payload=StixExportRequest(entity_types=["indicator", "report"]),
        user=analyst_user,
    )
    inds_default = [o for o in bundle_default["objects"] if o["type"] == "indicator"]
    assert len(inds_default) == 1
    assert inds_default[0]["name"] == "198[.]51[.]100[.]10"
    assert [o for o in bundle_default["objects"] if o["type"] == "report"] == []
    assert ex_tlp == 3  # red + amber + amber_strict
    assert ex_vis == 1  # private report

    # Audit log captures entity_types and exclusion counts.
    exp_audit = [a for a in db.audits if a.action == "stix.exported"][-1]
    assert exp_audit.details["excluded_tlp_count"] == 3
    assert exp_audit.details["excluded_visibility_count"] == 1
    assert "indicator" in exp_audit.details["entity_types"]

    # With include_amber=true: amber & amber_strict included, TLP:RED still hard-blocked.
    bundle_amber, _run2, ex_tlp2, _ex_vis2 = stix_service.export_stix_bundle(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=analyst_uid,
        payload=StixExportRequest(entity_types=["indicator"], include_amber=True),
        user=analyst_user,
    )
    inds_amber = [o for o in bundle_amber["objects"] if o["type"] == "indicator"]
    assert len(inds_amber) == 3
    assert ex_tlp2 == 1  # TLP:RED only

    # TLP 2.0 amber+strict UUID differs from amber, and marking-definition objects emitted.
    assert _TLP_MARKING_IDS["tlp_amber_strict"] != _TLP_MARKING_IDS["tlp_amber"]
    assert _TLP_MARKING_IDS["tlp_amber_strict"] == (
        "marking-definition--826578e1-40a3-4b3e-9c2d-9b3486600612"
    )
    marking_ids = {
        o["id"] for o in bundle_amber["objects"] if o["type"] == "marking-definition"
    }
    assert _TLP_MARKING_IDS["tlp_green"] in marking_ids
    assert _TLP_MARKING_IDS["tlp_amber"] in marking_ids
    assert _TLP_MARKING_IDS["tlp_amber_strict"] in marking_ids
    assert _TLP_MARKING_IDS["tlp_red"] not in marking_ids
