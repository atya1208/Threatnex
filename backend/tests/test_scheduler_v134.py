from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

import app.main  # noqa: F401
from app.cli import scheduler
from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import AuditLog, IntelligenceSource, Organization, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    get_auth_db_session,
    get_current_session,
)
from app.modules.security.crypto import hash_token_sha256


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

    def all(self) -> list[Any]:
        return list(self._rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None

    def scalar_one(self) -> Any:
        return self._rows[0] if self._rows else 0


class _InMemorySourcesDB:
    def __init__(self, sources: list[IntelligenceSource]) -> None:
        self.sources = list(sources)
        self.audits: list[AuditLog] = []
        self.commits = 0
        self.rollbacks = 0

    def add(self, obj: Any) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def execute(self, stmt: Any, *_args: Any, **_kwargs: Any) -> _ExecResult:
        sql = str(stmt)
        if "FROM intelligence_sources" in sql and "count(" in sql.lower():
            return _ExecResult([len(self.sources)])
        if "FROM intelligence_sources" in sql:
            rows = list(self.sources)
            if "is_enabled IS true" in sql or "is_enabled = true" in sql.lower():
                rows = [s for s in rows if s.is_enabled]
            return _ExecResult(rows)
        return _ExecResult([])


def _make_source(
    *,
    org_id: UUID | None,
    name: str,
    consecutive_failures: int = 0,
    next_retry_at: datetime | None = None,
    last_fetched_at: datetime | None = None,
    is_enabled: bool = True,
) -> IntelligenceSource:
    now = datetime.now(UTC)
    return IntelligenceSource(
        id=uuid4(),
        organization_id=org_id,
        name=name,
        url=f"https://example.org/{name.lower().replace(' ', '-')}.xml",
        source_type="rss",
        category="cert_advisory",
        region="global",
        is_enabled=is_enabled,
        poll_interval_minutes=60,
        reliability_tier="B_usually_reliable",
        reliability_notes=None,
        last_fetched_at=last_fetched_at,
        last_status="ok" if consecutive_failures == 0 else "error",
        last_error=None,
        consecutive_failures=consecutive_failures,
        next_retry_at=next_retry_at,
        created_by_user_id=None,
        created_at=now,
        updated_at=now,
    )


def _make_client(
    db: _InMemorySourcesDB,
    *,
    org_id: UUID,
    role: str = "analyst",
) -> TestClient:
    user = User(
        id=uuid4(),
        organization_id=org_id,
        email=f"{role}@threatnex.local",
        password_hash="not-used",
        display_name=role.title(),
        role=role,
        is_active=True,
    )
    session = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=org_id,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("csrf-123"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(
        app_env="testing",
        database_url="postgresql+psycopg://user:pass@localhost:5432/threatnex",
    )
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))

    def _override_db() -> Any:
        yield db

    def _override_session() -> tuple[UserSession, User]:
        return session, user

    app.dependency_overrides[get_auth_db_session] = _override_db
    app.dependency_overrides[get_current_session] = _override_session
    return TestClient(app)


def test_scheduler_overlap_lock_skips_cleanly(monkeypatch: Any) -> None:
    called = False

    def _fail_if_called(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("Should not execute scheduler body when lock is held")

    monkeypatch.setattr(scheduler, "_execute_scheduler_body", _fail_if_called)
    released = False

    def _releaser(_db: Any) -> None:
        nonlocal released
        released = True

    db = _InMemorySourcesDB([])
    result = scheduler.run_scheduler(
        db,  # type: ignore[arg-type]
        task="feeds",
        dry_run=False,
        lock_acquirer=lambda _db: False,
        lock_releaser=_releaser,
    )
    assert result["skipped_locked"] is True
    assert result["status"] == "skipped_locked"
    assert result["orgs_total"] == 0
    assert result["results"] == []
    assert called is False
    assert released is False


def test_compute_backoff_minutes_is_exponential_and_capped() -> None:
    assert scheduler.compute_backoff_minutes(0) == 10
    assert scheduler.compute_backoff_minutes(1) == 10
    assert scheduler.compute_backoff_minutes(2) == 20
    assert scheduler.compute_backoff_minutes(3) == 40
    assert scheduler.compute_backoff_minutes(10) == scheduler.MAX_BACKOFF_MINUTES
    assert scheduler.compute_backoff_minutes(50) == 1440


def test_fault_injection_backoff_redaction_and_recovery(monkeypatch: Any) -> None:
    org_id = uuid4()
    actor_id = uuid4()
    now = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)

    bad_src = _make_source(org_id=org_id, name="Broken Feed")
    good_src = _make_source(org_id=org_id, name="Healthy Feed")
    backed_off_src = _make_source(
        org_id=org_id,
        name="Backing Off Feed",
        consecutive_failures=3,
        next_retry_at=now + timedelta(minutes=30),
    )

    class _LoopDB(_InMemorySourcesDB):
        def __init__(self) -> None:
            super().__init__([bad_src, good_src, backed_off_src])
            self.orgs = [Organization(id=org_id, name="Org One", slug="org-one")]

        def execute(self, stmt: Any, *_args: Any, **_kwargs: Any) -> _ExecResult:
            sql = str(stmt)
            if "FROM organizations" in sql:
                return _ExecResult(self.orgs)
            return super().execute(stmt)

    db = _LoopDB()
    polled: list[str] = []
    tenant_events: list[tuple[str, UUID | None]] = []

    monkeypatch.setattr(scheduler, "_resolve_org_actor_user_id", lambda _db, _oid: actor_id)
    monkeypatch.setattr(scheduler, "_due_shared_sources", lambda _db, **_kw: [])
    monkeypatch.setattr(
        scheduler,
        "_due_sources",
        lambda _db, _oid, *, now, max_items: [
            s
            for s in db.sources
            if s.is_enabled and not scheduler.is_source_backing_off(s, now)
        ][:max_items],
    )

    def _fake_ingest(_db: Any, src: IntelligenceSource, **_kw: Any) -> Any:
        polled.append(src.name)
        if src.name == "Broken Feed":
            raise RuntimeError(
                "HTTP 401 Authorization: Bearer super-secret-token api_key=abc123 "
                "https://alice:hunter2@feed.example.org/rss"
            )
        return SimpleNamespace(status="ok", items_created=2)

    monkeypatch.setattr(scheduler, "ingest_source", _fake_ingest)

    res = scheduler.run_scheduler(
        db,  # type: ignore[arg-type]
        task="feeds",
        dry_run=False,
        now=now,
        tenant_context_setter=lambda _db, oid, **_kw: tenant_events.append(("set", oid)),
        tenant_context_clearer=lambda _db: tenant_events.append(("clear", None)),
        lock_acquirer=lambda _db: True,
        lock_releaser=lambda _db: None,
    )

    # Backed-off source was skipped; healthy source still ran despite broken source error.
    assert polled == ["Broken Feed", "Healthy Feed"]
    assert res["orgs_ok"] == 0
    assert res["orgs_failed"] == 1
    assert res["results"][0]["status"] == "partial_error"
    assert res["results"][0]["feeds"]["failed"] == 1
    assert res["results"][0]["feeds"]["processed"] == 1
    assert res["results"][0]["feeds"]["created"] == 2

    # Failure state updated & secret redacted.
    assert bad_src.consecutive_failures == 1
    assert bad_src.next_retry_at == now + timedelta(minutes=10)
    assert bad_src.last_error is not None
    assert "super-secret-token" not in bad_src.last_error
    assert "abc123" not in bad_src.last_error
    assert "hunter2" not in bad_src.last_error
    assert "[REDACTED]" in bad_src.last_error

    # Healthy source remained clean.
    assert good_src.consecutive_failures == 0
    assert good_src.next_retry_at is None

    # Audit event emitted without secrets.
    assert any(a.action == "source.poll_failed" for a in db.audits)
    audit_payload = str(db.audits[0].details)
    assert "super-secret-token" not in audit_payload
    assert "hunter2" not in audit_payload

    # Tenant context was set and cleared cleanly.
    assert ("set", org_id) in tenant_events
    assert ("clear", None) in tenant_events

    # Recovery: once backoff expires and poll succeeds, counters reset cleanly.
    scheduler.record_source_poll_success(bad_src)
    assert bad_src.consecutive_failures == 0
    assert bad_src.next_retry_at is None


def test_sources_and_scheduler_health_api_expose_backoff_fields() -> None:
    org_id = uuid4()
    now = datetime.now(UTC)
    future_early = now + timedelta(minutes=15)
    future_late = now + timedelta(minutes=90)

    src_healthy = _make_source(org_id=org_id, name="Healthy CERT")
    src_backoff_1 = _make_source(
        org_id=org_id,
        name="Retry Soon Feed",
        consecutive_failures=2,
        next_retry_at=future_early,
    )
    src_backoff_2 = _make_source(
        org_id=org_id,
        name="Retry Later Feed",
        consecutive_failures=5,
        next_retry_at=future_late,
    )
    src_disabled = _make_source(
        org_id=org_id,
        name="Disabled Feed",
        is_enabled=False,
    )

    db = _InMemorySourcesDB([src_healthy, src_backoff_1, src_backoff_2, src_disabled])
    client = _make_client(db, org_id=org_id, role="analyst")

    list_resp = client.get("/api/v1/sources")
    assert list_resp.status_code == 200
    items = {item["name"]: item for item in list_resp.json()["items"]}
    assert items["Retry Soon Feed"]["consecutive_failures"] == 2
    assert items["Retry Soon Feed"]["is_backing_off"] is True
    assert items["Retry Soon Feed"]["next_retry_at"] is not None
    assert items["Healthy CERT"]["consecutive_failures"] == 0
    assert items["Healthy CERT"]["is_backing_off"] is False
    assert items["Healthy CERT"]["next_retry_at"] is None

    health_resp = client.get("/api/v1/sources/scheduler-health")
    assert health_resp.status_code == 200
    health = health_resp.json()
    assert health["total_active_sources"] == 3
    assert health["backing_off_count"] == 2
    assert health["max_consecutive_failures"] == 5
    assert health["next_earliest_retry_at"] == future_early.isoformat()


def test_scheduler_multi_org_rls_context_isolation(monkeypatch: Any) -> None:
    org_a = Organization(id=uuid4(), name="Org A", slug="org-a")
    org_b = Organization(id=uuid4(), name="Org B", slug="org-b")

    class _TwoOrgDB(_InMemorySourcesDB):
        def __init__(self) -> None:
            super().__init__([])

        def execute(self, stmt: Any, *_args: Any, **_kwargs: Any) -> _ExecResult:
            if "FROM organizations" in str(stmt):
                return _ExecResult([org_a, org_b])
            return _ExecResult([])

    events: list[tuple[str, UUID | None]] = []
    monkeypatch.setattr(scheduler, "_due_shared_sources", lambda _db, **_kw: [])
    monkeypatch.setattr(scheduler, "_due_sources", lambda _db, _oid, **_kw: [])

    res = scheduler.run_scheduler(
        _TwoOrgDB(),  # type: ignore[arg-type]
        task="feeds",
        dry_run=True,
        tenant_context_setter=lambda _db, oid, **_kw: events.append(("set", oid)),
        tenant_context_clearer=lambda _db: events.append(("clear", None)),
    )
    assert res["orgs_total"] == 2
    assert res["orgs_ok"] == 2
    # Both orgs must bind and clear their own tenant context.
    assert events.count(("set", org_a.id)) >= 1
    assert events.count(("set", org_b.id)) >= 1
    assert events.count(("clear", None)) >= 2
