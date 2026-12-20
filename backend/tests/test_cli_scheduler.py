from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from app.cli import scheduler

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_cli_parser_and_validation() -> None:
    parser = scheduler.build_parser()
    args = parser.parse_args(["--task", "all", "--dry-run", "--max-items", "10"])
    assert args.task == "all"
    assert args.dry_run is True
    assert args.max_items == 10
    assert args.org_id is None

    with pytest.raises(SystemExit):
        parser.parse_args(["--task", "invalid_task"])

    assert scheduler.main(["--task", "feeds", "--max-items", "500"]) == 2


def test_sanitize_error_redacts_url_credentials_and_tokens() -> None:
    raw = (
        "Failed fetching https://alice:SuperSecretPass@example.com/feed.xml "
        "authorization=Bearer topsecret123"
    )
    cleaned = scheduler.sanitize_error(raw)
    assert "SuperSecretPass" not in cleaned
    assert "alice:" not in cleaned
    assert "topsecret123" not in cleaned
    assert "https://example.com/feed.xml" in cleaned
    assert len(cleaned) <= 240


def test_dry_run_binds_tenant_context_without_mutations(monkeypatch: pytest.MonkeyPatch) -> None:
    org_a = SimpleNamespace(id=uuid4())
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    due_src = SimpleNamespace(
        id=uuid4(),
        last_fetched_at=now - timedelta(hours=2),
        poll_interval_minutes=60,
    )
    due_taxii = SimpleNamespace(
        id=uuid4(),
        last_polled_at=None,
        poll_interval_minutes=60,
    )

    monkeypatch.setattr(scheduler, "_select_target_orgs", lambda _db, _org: [org_a])
    monkeypatch.setattr(scheduler, "_due_shared_sources", lambda *_a, **_kw: [])
    monkeypatch.setattr(scheduler, "_due_sources", lambda *_a, **_kw: [due_src])
    monkeypatch.setattr(scheduler, "_due_taxii_connections", lambda *_a, **_kw: [due_taxii])
    monkeypatch.setattr(scheduler, "_enabled_notification_rules", lambda *_a, **_kw: [uuid4()])

    ingest_spy = MagicMock()
    poll_spy = MagicMock()
    notify_spy = MagicMock()
    monkeypatch.setattr(scheduler, "ingest_source", ingest_spy)
    monkeypatch.setattr(scheduler, "poll_connection_and_import", poll_spy)
    monkeypatch.setattr(scheduler, "evaluate_notification_rules", notify_spy)

    bound_orgs: list[tuple[str, str | None]] = []
    cleared = 0

    def fake_set(
        _db: object, org_id: object, *, actor_role: str | None = None, **_kw: object
    ) -> None:
        bound_orgs.append((str(org_id), actor_role))

    def fake_clear(_db: object) -> None:
        nonlocal cleared
        cleared += 1

    db = MagicMock()
    summary = scheduler.run_scheduler(
        db,
        task="all",
        dry_run=True,
        max_items=25,
        now=now,
        tenant_context_setter=fake_set,
        tenant_context_clearer=fake_clear,
    )

    assert summary["dry_run"] is True
    assert summary["orgs_total"] == 1
    assert summary["orgs_ok"] == 1
    assert summary["orgs_failed"] == 0
    assert summary["results"][0]["feeds"]["due"] == 1
    assert summary["results"][0]["taxii"]["due"] == 1
    assert summary["results"][0]["notifications"]["enabled_rules"] == 1
    assert bound_orgs == [(str(org_a.id), "admin"), (str(org_a.id), "admin")]
    assert cleared == 2
    ingest_spy.assert_not_called()
    poll_spy.assert_not_called()
    notify_spy.assert_not_called()
    db.commit.assert_not_called()


def test_live_mode_isolates_org_errors_and_continues(monkeypatch: pytest.MonkeyPatch) -> None:
    org_fail = SimpleNamespace(id=uuid4())
    org_ok = SimpleNamespace(id=uuid4())
    actor_ok = uuid4()
    src_fail = SimpleNamespace(id=uuid4(), name="bad")
    src_ok = SimpleNamespace(id=uuid4(), name="good")

    monkeypatch.setattr(scheduler, "_select_target_orgs", lambda _db, _org: [org_fail, org_ok])
    monkeypatch.setattr(scheduler, "_due_shared_sources", lambda *_a, **_kw: [])
    monkeypatch.setattr(scheduler, "_resolve_org_actor_user_id", lambda _db, _oid: actor_ok)

    def fake_due_sources(_db: object, oid: object, **_kw: object) -> list[SimpleNamespace]:
        return [src_fail] if oid == org_fail.id else [src_ok]

    monkeypatch.setattr(scheduler, "_due_sources", fake_due_sources)

    def fake_ingest(_db: object, src: SimpleNamespace, **_kw: object) -> SimpleNamespace:
        if src.id == src_fail.id:
            raise RuntimeError("boom https://user:secret@bad.example/rss")
        return SimpleNamespace(status="ok", items_created=3)

    monkeypatch.setattr(scheduler, "ingest_source", fake_ingest)

    bound: list[str] = []
    db = MagicMock()
    summary = scheduler.run_scheduler(
        db,
        task="feeds",
        dry_run=False,
        max_items=10,
        tenant_context_setter=lambda _db, oid, **_kw: bound.append(str(oid)),
        tenant_context_clearer=lambda _db: None,
    )

    assert summary["orgs_total"] == 2
    assert summary["orgs_ok"] == 1
    assert summary["orgs_failed"] == 1
    assert str(org_fail.id) in bound
    assert str(org_ok.id) in bound
    assert summary["results"][0]["status"] == "partial_error"
    assert "secret" not in summary["results"][0]["errors"][0]
    assert summary["results"][1]["status"] == "ok"
    assert summary["results"][1]["feeds"]["created"] == 3


def test_systemd_units_and_deploy_guide_have_no_hardcoded_secrets() -> None:
    service = (REPO_ROOT / "deploy/systemd/threatnex-scheduler.service").read_text(encoding="utf-8")
    timer = (REPO_ROOT / "deploy/systemd/threatnex-scheduler.timer").read_text(encoding="utf-8")
    guide = (REPO_ROOT / "docs/DEPLOYMENT-ZERO-COST.md").read_text(encoding="utf-8")

    assert "EnvironmentFile=" in service
    assert "User=threatnex" in service
    assert "NoNewPrivileges=true" in service
    assert "app.cli.scheduler --task all" in service
    assert "postgresql://" not in service.lower()
    assert "password=" not in service.lower()

    assert "OnCalendar=hourly" in timer
    assert "RandomizedDelaySec=120" in timer
    assert "Unit=threatnex-scheduler.service" in timer

    assert "NOBYPASSRLS" in guide
    assert "verify_rls_and_backup.sh" in guide
    assert "threatnex-scheduler.timer" in guide
    assert "THREATNEX_ENV" in guide
    assert "THREATNEX_CORS_ORIGINS" in guide
    assert "SESSION_COOKIE_SECURE" not in guide or "no separate `SESSION_COOKIE_SECURE`" in guide


def test_shared_sources_polled_once_across_multiple_orgs(monkeypatch: pytest.MonkeyPatch) -> None:
    org_1 = SimpleNamespace(id=uuid4())
    org_2 = SimpleNamespace(id=uuid4())
    actor = uuid4()
    shared_src = SimpleNamespace(id=uuid4(), name="shared-cisa", organization_id=None)
    org1_src = SimpleNamespace(id=uuid4(), name="org1-private", organization_id=org_1.id)
    org2_src = SimpleNamespace(id=uuid4(), name="org2-private", organization_id=org_2.id)

    monkeypatch.setattr(scheduler, "_select_target_orgs", lambda _db, _org: [org_1, org_2])
    monkeypatch.setattr(scheduler, "_due_shared_sources", lambda *_a, **_kw: [shared_src])
    monkeypatch.setattr(
        scheduler,
        "_due_sources",
        lambda _db, oid, **_kw: [org1_src] if oid == org_1.id else [org2_src],
    )
    monkeypatch.setattr(scheduler, "_resolve_org_actor_user_id", lambda _db, _oid: actor)

    calls: list[tuple[str, str]] = []

    def fake_ingest(
        _db: object, src: SimpleNamespace, *, actor_org_id: object, **_kw: object
    ) -> SimpleNamespace:
        calls.append((src.name, str(actor_org_id)))
        return SimpleNamespace(status="ok", items_created=2)

    monkeypatch.setattr(scheduler, "ingest_source", fake_ingest)

    summary = scheduler.run_scheduler(
        MagicMock(),
        task="feeds",
        dry_run=False,
        max_items=25,
        tenant_context_setter=lambda *_a, **_kw: None,
        tenant_context_clearer=lambda _db: None,
    )

    assert summary["shared_feeds"]["due"] == 1
    assert summary["shared_feeds"]["processed"] == 1
    assert summary["shared_feeds"]["created"] == 2
    assert summary["orgs_ok"] == 2
    # Shared feed ingested EXACTLY ONCE, plus each org's private feed once.
    assert [c[0] for c in calls] == ["shared-cisa", "org1-private", "org2-private"]
    assert calls[0][1] == str(org_1.id)
    assert calls[1][1] == str(org_1.id)
    assert calls[2][1] == str(org_2.id)


def test_shared_source_failure_does_not_block_org_feeds(monkeypatch: pytest.MonkeyPatch) -> None:
    org_1 = SimpleNamespace(id=uuid4())
    actor = uuid4()
    shared_bad = SimpleNamespace(id=uuid4(), name="shared-bad", organization_id=None)
    org1_good = SimpleNamespace(id=uuid4(), name="org1-good", organization_id=org_1.id)

    monkeypatch.setattr(scheduler, "_select_target_orgs", lambda _db, _org: [org_1])
    monkeypatch.setattr(scheduler, "_due_shared_sources", lambda *_a, **_kw: [shared_bad])
    monkeypatch.setattr(scheduler, "_due_sources", lambda *_a, **_kw: [org1_good])
    monkeypatch.setattr(scheduler, "_resolve_org_actor_user_id", lambda _db, _oid: actor)

    def fake_ingest(_db: object, src: SimpleNamespace, **_kw: object) -> SimpleNamespace:
        if src.name == "shared-bad":
            raise RuntimeError("timeout https://u:pw@shared.example/feed")
        return SimpleNamespace(status="ok", items_created=4)

    monkeypatch.setattr(scheduler, "ingest_source", fake_ingest)

    summary = scheduler.run_scheduler(
        MagicMock(),
        task="feeds",
        dry_run=False,
        max_items=25,
        tenant_context_setter=lambda *_a, **_kw: None,
        tenant_context_clearer=lambda _db: None,
    )

    assert summary["shared_feeds"]["failed"] == 1
    assert "pw@" not in summary["shared_feeds"]["errors"][0]
    assert summary["orgs_ok"] == 1
    assert summary["results"][0]["feeds"]["created"] == 4


def test_targeted_org_run_skips_shared_feeds(monkeypatch: pytest.MonkeyPatch) -> None:
    org_1 = SimpleNamespace(id=uuid4())
    shared_spy = MagicMock()
    monkeypatch.setattr(scheduler, "_select_target_orgs", lambda _db, _org: [org_1])
    monkeypatch.setattr(scheduler, "_due_shared_sources", shared_spy)
    monkeypatch.setattr(scheduler, "_due_sources", lambda *_a, **_kw: [])

    summary = scheduler.run_scheduler(
        MagicMock(),
        task="feeds",
        org_id=org_1.id,
        dry_run=True,
        max_items=10,
        tenant_context_setter=lambda *_a, **_kw: None,
        tenant_context_clearer=lambda _db: None,
    )

    shared_spy.assert_not_called()
    assert summary["shared_feeds"]["due"] == 0
