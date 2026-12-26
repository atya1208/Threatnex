from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import MagicMock
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.services.feed_retention import prune_feed_data

feeds_router = importlib.import_module("app.modules.feeds.router")


class _FakeResult:
    def __init__(self, *, scalar: int = 0, ids: list[UUID] | None = None, rowcount: int = 0):
        self._scalar = scalar
        self._ids = ids or []
        self.rowcount = rowcount

    def scalar_one(self) -> int:
        return self._scalar

    def scalars(self) -> _FakeResult:
        return self

    def all(self) -> list[UUID]:
        return list(self._ids)


class _RecordingRetentionDB:
    """In-memory DB recorder verifying exact PostgreSQL SQL, dry-run safety, and batching."""

    def __init__(
        self,
        *,
        ioc_ids: list[UUID] | None = None,
        item_ids: list[UUID] | None = None,
        run_ids: list[UUID] | None = None,
    ) -> None:
        self.remaining: dict[str, list[UUID]] = {
            "iocs": list(ioc_ids or []),
            "intelligence_items": list(item_ids or []),
            "feed_fetch_runs": list(run_ids or []),
        }
        self.deleted: dict[str, list[UUID]] = {
            "iocs": [],
            "intelligence_items": [],
            "feed_fetch_runs": [],
        }
        self.executed_sql: list[str] = []
        self.flushed = False
        self.committed = False

    def _compile(self, stmt: Any) -> str:
        return str(stmt.compile(dialect=postgresql.dialect()))

    def _table_from_sql(self, sql: str) -> str:
        for name in ("intelligence_items", "feed_fetch_runs", "iocs"):
            if f"FROM {name}" in sql or f"DELETE FROM {name}" in sql:
                return name
        return ""

    def execute(self, stmt: Any) -> _FakeResult:
        sql = self._compile(stmt)
        self.executed_sql.append(sql)
        table = self._table_from_sql(sql)

        if sql.startswith("SELECT count("):
            return _FakeResult(scalar=len(self.remaining.get(table, [])))

        if sql.startswith("SELECT "):
            # Chunked select with LIMIT
            limit = getattr(stmt, "_limit_clause", None)
            batch_n = int(limit.value) if limit is not None else len(self.remaining[table])
            return _FakeResult(ids=self.remaining[table][:batch_n])

        if sql.startswith("DELETE "):
            # Pop the matching batch ids from remaining
            batch_n = len(stmt.compile().params.get("id_1", []))
            if batch_n == 0:
                batch = list(self.remaining[table])
                self.remaining[table] = []
            else:
                batch = self.remaining[table][:batch_n]
                self.remaining[table] = self.remaining[table][batch_n:]
            self.deleted[table].extend(batch)
            return _FakeResult(rowcount=len(batch))

        return _FakeResult()

    def flush(self) -> None:
        self.flushed = True

    def commit(self) -> None:
        self.committed = True


def _build_test_client(user: User, fake_db: Any) -> TestClient:
    settings = Settings(env="test")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=user.organization_id,
        token_hash="a" * 64,
        csrf_token_hash="b" * 64,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )

    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[require_csrf] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "session-tok")
    client.headers.update({CSRF_HEADER_NAME: "csrf-tok"})
    return client


def test_retention_prunes_old_unreferenced_items_iocs_and_runs_in_batches() -> None:
    org_id = uuid4()
    item_ids = [uuid4(), uuid4(), uuid4()]
    ioc_ids = [uuid4(), uuid4()]
    run_ids = [uuid4()]
    db = _RecordingRetentionDB(ioc_ids=ioc_ids, item_ids=item_ids, run_ids=run_ids)

    cfg = Settings(
        env="test",
        feed_retention_enabled=True,
        feed_retention_days=2,
        feed_retention_batch_size=2,
    )
    result = prune_feed_data(db, organization_id=org_id, settings=cfg, dry_run=False)  # type: ignore[arg-type]

    assert result == {
        "items_pruned": 3,
        "iocs_pruned": 2,
        "runs_pruned": 1,
        "dry_run": False,
    }
    assert db.remaining == {"iocs": [], "intelligence_items": [], "feed_fetch_runs": []}
    assert db.flushed is True
    assert db.committed is True

    # Ensure tenant scoping + LIMIT batching + NOT EXISTS preservation guards are compiled
    item_selects = [s for s in db.executed_sql if s.startswith("SELECT intelligence_items.id")]
    assert item_selects
    sql = item_selects[0]
    assert "intelligence_items.organization_id =" in sql
    assert "LIMIT" in sql
    for guarded_table in (
        "intelligence_bookmarks",
        "watchlist_hits",
        "report_evidence_links",
        "hunt_nodes",
        "mitre_mappings",
        "threat_actor_evidence",
        "malware_references",
        "campaign_links",
        "vulnerability_links",
        "certin_advisories",
        "iocs",
    ):
        assert f"NOT (EXISTS (SELECT {guarded_table}.id" in sql, f"Missing guard: {guarded_table}"

    ioc_selects = [s for s in db.executed_sql if s.startswith("SELECT iocs.id")]
    assert ioc_selects
    ioc_sql = ioc_selects[0]
    assert "iocs.organization_id =" in ioc_sql
    for guarded_table in (
        "watchlist_hits",
        "report_evidence_links",
        "hunt_nodes",
        "mitre_mappings",
        "threat_actor_evidence",
        "malware_references",
        "campaign_links",
        "vulnerability_links",
    ):
        assert f"NOT (EXISTS (SELECT {guarded_table}.id" in ioc_sql, (
            f"Missing IOC guard: {guarded_table}"
        )


def test_retention_dry_run_deletes_zero_rows() -> None:
    org_id = uuid4()
    item_ids = [uuid4(), uuid4()]
    ioc_ids = [uuid4()]
    run_ids = [uuid4(), uuid4(), uuid4()]
    db = _RecordingRetentionDB(ioc_ids=ioc_ids, item_ids=item_ids, run_ids=run_ids)

    cfg = Settings(env="test", feed_retention_enabled=True, feed_retention_days=2)
    result = prune_feed_data(db, organization_id=org_id, settings=cfg, dry_run=True)  # type: ignore[arg-type]

    assert result == {
        "items_pruned": 2,
        "iocs_pruned": 1,
        "runs_pruned": 3,
        "dry_run": True,
    }
    assert all(not s.startswith("DELETE ") for s in db.executed_sql)
    assert db.committed is False
    assert len(db.remaining["intelligence_items"]) == 2
    assert len(db.remaining["iocs"]) == 1
    assert len(db.remaining["feed_fetch_runs"]) == 3


def test_retention_days_zero_or_disabled_skips_pruning() -> None:
    org_id = uuid4()
    db = _RecordingRetentionDB(item_ids=[uuid4()], ioc_ids=[uuid4()], run_ids=[uuid4()])

    zero_days_cfg = Settings(env="test", feed_retention_enabled=True, feed_retention_days=0)
    res_zero = prune_feed_data(db, organization_id=org_id, settings=zero_days_cfg, dry_run=False)  # type: ignore[arg-type]
    assert res_zero == {"items_pruned": 0, "iocs_pruned": 0, "runs_pruned": 0, "dry_run": False}
    assert db.executed_sql == []

    disabled_cfg = Settings(env="test", feed_retention_enabled=False, feed_retention_days=2)
    res_dis = prune_feed_data(db, organization_id=org_id, settings=disabled_cfg, dry_run=False)  # type: ignore[arg-type]
    assert res_dis == {"items_pruned": 0, "iocs_pruned": 0, "runs_pruned": 0, "dry_run": False}
    assert db.executed_sql == []


def test_retention_endpoint_enforces_admin_only_rbac(monkeypatch: Any) -> None:
    org_id = uuid4()
    bind_mock = MagicMock()
    monkeypatch.setattr(feeds_router, "set_tenant_context", bind_mock)

    db = _RecordingRetentionDB(item_ids=[uuid4()], ioc_ids=[], run_ids=[uuid4()])

    for role in ("viewer", "analyst"):
        non_admin = User(
            id=uuid4(),
            organization_id=org_id,
            email=f"{role}@example.local",
            display_name=role.title(),
            role=role,
            password_hash="x",
            is_active=True,
        )
        client = _build_test_client(non_admin, db)
        resp = client.post("/api/v1/feeds/retention/prune?dry_run=true")
        assert resp.status_code == 403

    admin = User(
        id=uuid4(),
        organization_id=org_id,
        email="admin@example.local",
        display_name="Admin",
        role="admin",
        password_hash="x",
        is_active=True,
    )
    client = _build_test_client(admin, db)
    resp = client.post("/api/v1/feeds/retention/prune?dry_run=true")
    assert resp.status_code == 200
    assert resp.json() == {
        "items_pruned": 1,
        "iocs_pruned": 0,
        "runs_pruned": 1,
        "dry_run": True,
    }
    bind_mock.assert_called_once()
