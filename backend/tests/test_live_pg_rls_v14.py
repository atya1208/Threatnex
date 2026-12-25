from __future__ import annotations

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text

from app.cli.scheduler import SCHEDULER_ADVISORY_LOCK_KEY

_LIVE_FLAG = os.getenv("THREATNEX_RUN_LIVE_PG_PROBE") == "1"
_PG_URL = os.getenv("THREATNEX_LIVE_PG_URL") or os.getenv("DATABASE_URL") or ""
_ENABLED = _LIVE_FLAG and _PG_URL.startswith(("postgresql://", "postgresql+psycopg://"))

pytestmark = pytest.mark.skipif(
    not _ENABLED,
    reason=(
        "Opt-in live PostgreSQL probe skipped. Set THREATNEX_RUN_LIVE_PG_PROBE=1 and "
        "THREATNEX_LIVE_PG_URL (or DATABASE_URL) to run."
    ),
)

_EXPECTED_HEAD = "20261225_0042"
_FOUNDATION_EXCEPTIONS = {"organizations", "workspace_state", "alembic_version"}


def test_live_pg_alembic_head_and_force_rls() -> None:
    engine = create_engine(_PG_URL, pool_pre_ping=True)
    with engine.connect() as conn:
        rev = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        assert rev == _EXPECTED_HEAD, f"Expected Alembic head {_EXPECTED_HEAD}, got {rev}"

        rows = conn.execute(
            text(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relkind = 'r'
                ORDER BY c.relname
                """
            )
        ).all()
        missing = [
            name
            for name, rls, force in rows
            if name not in _FOUNDATION_EXCEPTIONS and (not rls or not force)
        ]
        assert not missing, f"Tables missing ENABLE/FORCE ROW LEVEL SECURITY: {missing}"


def test_live_pg_tenant_isolation_and_advisory_lock_contention() -> None:
    engine = create_engine(_PG_URL, pool_pre_ping=True)
    org_a = str(uuid4())
    org_b = str(uuid4())

    with engine.connect() as conn_a, engine.connect() as conn_b:
        # Advisory lock contention check across two separate PostgreSQL connections.
        got_a = conn_a.execute(
            text("SELECT pg_try_advisory_lock(:k)"), {"k": SCHEDULER_ADVISORY_LOCK_KEY}
        ).scalar_one()
        assert got_a is True
        try:
            got_b = conn_b.execute(
                text("SELECT pg_try_advisory_lock(:k)"), {"k": SCHEDULER_ADVISORY_LOCK_KEY}
            ).scalar_one()
            assert got_b is False, "Second connection must not acquire held scheduler lock"
        finally:
            conn_a.execute(
                text("SELECT pg_advisory_unlock(:k)"), {"k": SCHEDULER_ADVISORY_LOCK_KEY}
            )

        # Verify session-local tenant GUC binding does not leak across connections.
        conn_a.execute(
            text("SELECT set_config('app.current_org_id', :oid, true)"), {"oid": org_a}
        )
        seen_a = conn_a.execute(text("SELECT current_setting('app.current_org_id', true)")).scalar()
        seen_b = conn_b.execute(text("SELECT current_setting('app.current_org_id', true)")).scalar()
        assert seen_a == org_a
        assert seen_b != org_a and seen_b != org_b
