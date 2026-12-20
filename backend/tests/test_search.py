from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import CertInAdvisory, IntelligenceItem, SavedSearch, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.search.query import compute_matched_terms_and_score, extract_query_terms
from app.modules.search.service import run_unified_search
from app.modules.security.crypto import hash_token_sha256

search_router = importlib.import_module("app.modules.search.router")


def test_query_term_extraction_and_scoring_ignores_injection_chars() -> None:
    terms = extract_query_terms("ransomware' OR 1=1; -- CVE-2026-1234 ransomware")
    assert "ransomware" in terms
    assert "CVE-2026-1234" in terms
    # Deduplicated
    assert len([t for t in terms if t.lower() == "ransomware"]) == 1

    matched, score = compute_matched_terms_and_score(
        ["ransomware", "CVE-2026-1234"],
        title="Ransomware attack overview",
        summary="Exploits CVE-2026-1234 in edge appliance.",
    )
    assert matched == ["ransomware", "CVE-2026-1234"]
    assert score == 3.0  # title(2.0) + body(1.0)


def test_unified_search_merges_items_and_certin_with_provenance_and_facets() -> None:
    now = datetime.now(UTC)
    org_id = uuid4()

    intel = IntelligenceItem(
        id=uuid4(),
        organization_id=org_id,
        source_id=uuid4(),
        source_name_snapshot="BleepingComputer",
        canonical_url="https://www.bleepingcomputer.com/news/9",
        title="Critical ransomware targets Apache CVE-2026-5555",
        summary="Observed exploitation details.",
        raw_categories=["ransomware"],
        region="global",
        category="news",
        threat_type="ransomware",
        severity_hint="critical",
        cve_ids=["CVE-2026-5555"],
        triage_status="new",
        published_at=None,
        collected_at=now,
        content_hash="d" * 64,
        epistemic_label="source_claim",
    )
    adv = CertInAdvisory(
        id=uuid4(),
        organization_id=None,
        advisory_id="CIVN-2026-0055",
        advisory_type="vulnerability_note",
        severity="high",
        title="Apache CVE-2026-5555 Advisory",
        summary="Patch immediately.",
        affected_software=["Apache"],
        cve_ids=["CVE-2026-5555"],
        original_url="https://www.cert-in.org.in/CIVN-2026-0055",
        published_at=now - timedelta(days=1),
        collected_at=now,
        epistemic_label="source_claim",
        triage_status="new",
    )

    class _Exec:
        def __init__(self, rows: list[object]) -> None:
            self._rows = rows

        def scalars(self) -> _Exec:
            return self

        def all(self) -> list[object]:
            return self._rows

    fake_db = MagicMock()
    fake_db.get_bind.return_value = None
    fake_db.execute.side_effect = [_Exec([intel]), _Exec([adv])]

    res = run_unified_search(
        fake_db,
        organization_id=org_id,
        q="CVE-2026-5555",
        sort="relevance",
    )
    assert res.engine == "parameterized_fallback"
    assert res.total == 2
    assert res.facets.by_record_type == {"intel_item": 1, "certin_advisory": 1}
    assert res.facets.by_region == {"global": 1, "india": 1}
    assert res.facets.by_severity == {"critical": 1, "high": 1}

    by_type = {item.record_type: item for item in res.items}
    assert by_type["intel_item"].published_at is None
    assert by_type["intel_item"].epistemic_label == "source_claim"
    assert by_type["certin_advisory"].source_name == "CERT-In"
    assert "CIVN-2026-0055" in by_type["certin_advisory"].title

    # SQL-injection-like string handled safely as plain token parameter
    fake_db.execute.side_effect = [_Exec([intel]), _Exec([])]
    sqli = run_unified_search(
        fake_db,
        organization_id=org_id,
        q="'; DROP TABLE intelligence_items; --",
    )
    assert sqli.total == 0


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


def test_saved_search_crud_csrf_viewer_rbac_and_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    viewer_client, _, _ = _build_client("viewer")
    assert viewer_client.post("/api/v1/search/saved", json={"name": "Preset"}).status_code == 403
    assert viewer_client.delete(f"/api/v1/search/saved/{uuid4()}").status_code == 403

    analyst_client, analyst, sess = _build_client("analyst")
    # Missing CSRF rejected
    assert analyst_client.post("/api/v1/search/saved", json={"name": "Preset"}).status_code == 403

    analyst_client.app.dependency_overrides[require_csrf] = lambda: (sess, analyst)  # type: ignore[attr-defined]
    monkeypatch.setattr(search_router, "set_tenant_context", lambda *_a, **_kw: None)
    audits: list[dict[str, object]] = []
    monkeypatch.setattr(
        search_router,
        "record_audit_event",
        lambda _db, **kwargs: audits.append(kwargs),
    )

    # Extra field / blank name rejected
    assert (
        analyst_client.post(
            "/api/v1/search/saved",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"name": "   "},
        ).status_code
        == 422
    )
    assert (
        analyst_client.post(
            "/api/v1/search/saved",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"name": "Bad", "organization_id": str(uuid4())},
        ).status_code
        == 422
    )

    now = datetime.now(UTC)

    def _populate(obj: object) -> None:
        if isinstance(obj, SavedSearch):
            obj.id = obj.id or uuid4()
            obj.created_at = now
            obj.updated_at = now

    fake_db = MagicMock()
    fake_db.refresh.side_effect = _populate
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    created = analyst_client.post(
        "/api/v1/search/saved",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={
            "name": "Critical India CVEs",
            "query_text": "CVE-2026",
            "filters": {"region": "india", "severity": "critical"},
        },
    )
    assert created.status_code == 201
    assert created.json()["name"] == "Critical India CVEs"
    assert audits[-1]["action"] == "search.saved_created"

    saved_obj = SavedSearch(
        id=uuid4(),
        organization_id=analyst.organization_id,
        owner_user_id=analyst.id,
        name="Critical India CVEs",
        query_text="CVE-2026",
        filters={"region": "india"},
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = saved_obj

    deleted = analyst_client.delete(
        f"/api/v1/search/saved/{saved_obj.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert deleted.status_code == 204
    assert audits[-1]["action"] == "search.saved_deleted"
