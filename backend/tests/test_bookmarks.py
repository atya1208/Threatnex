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
    CertInAdvisory,
    IntelligenceBookmark,
    IntelligenceItem,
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
from app.modules.bookmarks.schemas import (
    BookmarkCreateRequest,
    BookmarkUpdateRequest,
    normalize_tags,
)
from app.modules.bookmarks.service import create_bookmark, update_bookmark
from app.modules.security.crypto import hash_token_sha256

bookmarks_router = importlib.import_module("app.modules.bookmarks.router")
bookmarks_service = importlib.import_module("app.modules.bookmarks.service")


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


def test_normalize_tags_deduplicates_lowercases_and_caps() -> None:
    raw = ["  Ransomware ", "ransomware", "", "   ", "CVE-2026-1"] + [f"t{i}" for i in range(30)]
    norm = normalize_tags(raw)
    assert len(norm) == 20
    assert norm[0] == "ransomware"
    assert norm[1] == "cve-2026-1"
    assert "" not in norm


def test_create_bookmark_snapshots_provenance_and_rejects_duplicate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        bookmarks_service, "record_audit_event", lambda _db, **kw: audit_calls.append(kw)
    )
    now = datetime.now(UTC)
    org_id = uuid4()
    actor_id = uuid4()

    item = IntelligenceItem(
        id=uuid4(),
        organization_id=None,
        source_id=uuid4(),
        source_name_snapshot="CISA KEV",
        canonical_url="https://www.cisa.gov/known-exploited/1",
        title="Active Exploitation Alert",
        published_at=None,
        collected_at=now,
        content_hash="a" * 64,
        epistemic_label="source_claim",
    )
    fake_db = MagicMock()
    r_item = MagicMock()
    r_item.scalar_one_or_none.return_value = item
    r_dup = MagicMock()
    r_dup.scalar_one_or_none.return_value = None
    fake_db.execute.side_effect = [r_item, r_dup]

    payload = BookmarkCreateRequest(
        record_type="intel_item",
        record_id=item.id,
        tags=["  ZeroDay ", "zeroday", "CISA"],
        classification="tlp_amber",
        priority="high",
        folder="  Hunting ",
    )
    bm = create_bookmark(fake_db, payload=payload, actor_org_id=org_id, actor_user_id=actor_id)
    assert bm.title_snapshot == item.title
    assert bm.source_name_snapshot == "CISA KEV"
    assert bm.original_url_snapshot == item.canonical_url
    assert bm.published_at_snapshot is None
    assert bm.collected_at_snapshot == now
    assert bm.tags == ["zeroday", "cisa"]
    assert bm.folder == "hunting"
    assert bm.is_archived is False
    assert bm.archived_at is None
    assert audit_calls[0]["action"] == "bookmark.created"

    # Duplicate raises 409 Conflict
    fake_db2 = MagicMock()
    r_item2 = MagicMock()
    r_item2.scalar_one_or_none.return_value = item
    r_dup2 = MagicMock()
    r_dup2.scalar_one_or_none.return_value = bm
    fake_db2.execute.side_effect = [r_item2, r_dup2]
    with pytest.raises(HTTPException) as exc:
        create_bookmark(fake_db2, payload=payload, actor_org_id=org_id, actor_user_id=actor_id)
    assert exc.value.status_code == 409


def test_create_certin_bookmark_and_archive_restore_immutability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        bookmarks_service, "record_audit_event", lambda _db, **kw: audit_calls.append(kw)
    )
    now = datetime.now(UTC)
    org_id = uuid4()
    actor_id = uuid4()

    adv = CertInAdvisory(
        id=uuid4(),
        organization_id=None,
        advisory_id="CIVN-2026-0099",
        advisory_type="vulnerability_note",
        severity="critical",
        title="Multiple Vulnerabilities in Browser",
        original_url="https://www.cert-in.org.in/advisory/99",
        published_at=now - timedelta(days=1),
        collected_at=now,
        epistemic_label="source_claim",
        triage_status="new",
    )
    fake_db = MagicMock()
    r_adv = MagicMock()
    r_adv.scalar_one_or_none.return_value = adv
    r_dup = MagicMock()
    r_dup.scalar_one_or_none.return_value = None
    fake_db.execute.side_effect = [r_adv, r_dup]

    bm = create_bookmark(
        fake_db,
        payload=BookmarkCreateRequest(record_type="certin_advisory", record_id=adv.id),
        actor_org_id=org_id,
        actor_user_id=actor_id,
    )
    assert bm.source_name_snapshot == "CERT-In (CIVN-2026-0099)"
    assert bm.certin_advisory_id == adv.id
    assert bm.intel_item_id is None
    orig_title = bm.title_snapshot
    orig_url = bm.original_url_snapshot

    # Archive sets archived_at & emits bookmark.archived
    archived = update_bookmark(
        fake_db,
        bookmark=bm,
        payload=BookmarkUpdateRequest(is_archived=True, annotation="Monitor patch rollout"),
        actor_org_id=org_id,
        actor_user_id=actor_id,
    )
    assert archived.is_archived is True
    assert archived.archived_at is not None
    assert archived.title_snapshot == orig_title
    assert archived.original_url_snapshot == orig_url
    assert audit_calls[-1]["action"] == "bookmark.archived"

    # Restore clears archived_at & emits bookmark.restored
    restored = update_bookmark(
        fake_db,
        bookmark=bm,
        payload=BookmarkUpdateRequest(is_archived=False),
        actor_org_id=org_id,
        actor_user_id=actor_id,
    )
    assert restored.is_archived is False
    assert restored.archived_at is None
    assert audit_calls[-1]["action"] == "bookmark.restored"


def test_bookmark_endpoints_rbac_csrf_and_delete_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bookmarks_router, "set_tenant_context", lambda *_a, **_kw: None)
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        bookmarks_router, "record_audit_event", lambda _db, **kw: audit_calls.append(kw)
    )

    # Viewer cannot create/update/delete
    viewer_client, viewer, viewer_sess = _build_client("viewer")
    viewer_client.app.dependency_overrides[require_csrf] = lambda: (viewer_sess, viewer)  # type: ignore[attr-defined]
    assert (
        viewer_client.post(
            "/api/v1/bookmarks",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"record_type": "intel_item", "record_id": str(uuid4())},
        ).status_code
        == 403
    )
    assert (
        viewer_client.delete(
            f"/api/v1/bookmarks/{uuid4()}",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 403
    )

    # Missing CSRF blocked
    analyst_client, analyst, analyst_sess = _build_client("analyst")
    assert (
        analyst_client.post(
            "/api/v1/bookmarks",
            json={"record_type": "intel_item", "record_id": str(uuid4())},
        ).status_code
        == 403
    )

    # Reject extra fields (e.g. attempt to spoof title_snapshot)
    analyst_client.app.dependency_overrides[require_csrf] = lambda: (analyst_sess, analyst)  # type: ignore[attr-defined]
    bm_id = uuid4()
    assert (
        analyst_client.patch(
            f"/api/v1/bookmarks/{bm_id}",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"title_snapshot": "Forged Title"},
        ).status_code
        == 422
    )

    # Delete emits bookmark.deleted and returns 204
    bm = IntelligenceBookmark(
        id=bm_id,
        organization_id=analyst.organization_id,
        record_type="intel_item",
        intel_item_id=None,
        certin_advisory_id=None,
        title_snapshot="Saved Alert",
        source_name_snapshot="Feed X",
        original_url_snapshot="https://example.org/x",
        collected_at_snapshot=datetime.now(UTC),
        tags=[],
        classification="tlp_green",
        priority="medium",
        folder="general",
        epistemic_label="analyst_assessment",
        is_archived=False,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = bm
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    del_resp = analyst_client.delete(
        f"/api/v1/bookmarks/{bm_id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert del_resp.status_code == 204
    fake_db.delete.assert_called_once_with(bm)
    assert audit_calls[-1]["action"] == "bookmark.deleted"
