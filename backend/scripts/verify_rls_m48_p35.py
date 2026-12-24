#!/usr/bin/env python3
"""Reusable PostgreSQL NOBYPASSRLS 2-org tenant isolation probe for migrations 0034-0038.

Usage:
    DATABASE_URL="postgresql://$PGUSER:$PGPASSWORD@127.0.0.1:5432/db" \
        uv run --locked python scripts/verify_rls_m48_p35.py
"""

from __future__ import annotations

import argparse
import os
import sys
import uuid
from collections.abc import Callable

import psycopg
from psycopg.errors import InsufficientPrivilege

PROBE_ROLE = "threatnex_rls_probe_app"
TABLES: tuple[str, ...] = (
    "intel_requirements",
    "investigation_playbooks",
    "playbook_runs",
    "org_assets",
    "shift_handovers",
    "hunt_queue_items",
    "hunt_internal_searches",
    "hunt_case_decisions",
)


def _normalize_dsn(raw_dsn: str) -> str:
    if raw_dsn.startswith("postgresql+psycopg://"):
        return "postgresql://" + raw_dsn.removeprefix("postgresql+psycopg://")
    return raw_dsn


def ensure_nobypassrls_role(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (PROBE_ROLE,))
        if cur.fetchone() is None:
            cur.execute(f"CREATE ROLE {PROBE_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS;")
        else:
            cur.execute(f"ALTER ROLE {PROBE_ROLE} NOSUPERUSER NOBYPASSRLS;")
        cur.execute(f"GRANT USAGE ON SCHEMA public TO {PROBE_ROLE};")
        for tbl in (*TABLES, "organizations", "hunt_cases"):
            cur.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tbl} TO {PROBE_ROLE};")
    conn.commit()


def verify_force_rls(cur: psycopg.Cursor) -> None:
    cur.execute(
        """
        SELECT relname, relrowsecurity, relforcerowsecurity
        FROM pg_class
        WHERE relname = ANY(%s)
        ORDER BY relname;
        """,
        (list(TABLES),),
    )
    rows = {r[0]: (r[1], r[2]) for r in cur.fetchall()}
    for tbl in TABLES:
        assert tbl in rows, f"Table missing: {tbl}"
        rls, force_rls = rows[tbl]
        assert rls and force_rls, (
            f"{tbl}: expected RLS=True & FORCE_RLS=True, got {(rls, force_rls)}"
        )
    print(f"[PASS] pg_class RLS + FORCE RLS verified on all {len(TABLES)} tables")


def build_intel_req_insert(cur: psycopg.Cursor, org_id: str, tag: str) -> tuple[str, list[object]]:
    cur.execute(
        """
        SELECT column_name, data_type
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'intel_requirements'
          AND is_nullable = 'NO'
          AND column_default IS NULL
        ORDER BY ordinal_position;
        """
    )
    cols: list[str] = []
    vals: list[object] = []
    for col, dtype in cur.fetchall():
        cols.append(col)
        if col == "organization_id":
            vals.append(org_id)
        elif "code" in col:
            vals.append(f"PIR-{tag}")
        elif col in ("requirement_type", "kind", "type"):
            vals.append("pir")
        elif col == "priority":
            vals.append("high")
        elif col == "status":
            vals.append("open")
        elif "int" in dtype:
            vals.append(1)
        elif "bool" in dtype:
            vals.append(False)
        else:
            vals.append(f"Probe {col} {tag}")
    placeholders = ", ".join(["%s"] * len(cols))
    col_sql = ", ".join(cols)
    return f"INSERT INTO intel_requirements ({col_sql}) VALUES ({placeholders}) RETURNING id", vals


def probe_table(
    cur: psycopg.Cursor,
    tbl: str,
    org_a: str,
    org_b: str,
    insert_fn: Callable[[str, str], tuple[str, list[object]]],
) -> tuple[str, str]:
    cur.execute("SELECT set_config('app.current_org_id', %s, true);", (org_a,))
    sql_a, params_a = insert_fn(org_a, "A")
    cur.execute(sql_a, params_a)
    row_a = cur.fetchone()
    assert row_a is not None
    id_a = str(row_a[0])

    cur.execute("SAVEPOINT sp_cross_write;")
    try:
        sql_bad, params_bad = insert_fn(org_b, "BAD")
        cur.execute(sql_bad, params_bad)
        raise AssertionError(f"{tbl}: cross-tenant INSERT unexpectedly succeeded!")
    except InsufficientPrivilege:
        cur.execute("ROLLBACK TO SAVEPOINT sp_cross_write;")
    finally:
        cur.execute("RELEASE SAVEPOINT sp_cross_write;")

    cur.execute("SELECT set_config('app.current_org_id', %s, true);", (org_b,))
    sql_b, params_b = insert_fn(org_b, "B")
    cur.execute(sql_b, params_b)
    row_b = cur.fetchone()
    assert row_b is not None
    id_b = str(row_b[0])

    cur.execute(f"SELECT id::text FROM {tbl};")
    visible_b = {r[0] for r in cur.fetchall()}
    assert id_b in visible_b and id_a not in visible_b, f"{tbl}: Org B leaked Org A ({visible_b})"

    cur.execute(f"DELETE FROM {tbl} WHERE id = %s;", (id_a,))
    assert cur.rowcount == 0, f"{tbl}: Org B deleted Org A row!"

    cur.execute("SELECT set_config('app.current_org_id', %s, true);", (org_a,))
    cur.execute(f"SELECT id::text FROM {tbl};")
    visible_a = {r[0] for r in cur.fetchall()}
    assert id_a in visible_a and id_b not in visible_a, f"{tbl}: Org A leaked Org B ({visible_a})"

    cur.execute("SELECT set_config('app.current_org_id', '', true);")
    cur.execute(f"SELECT count(*) FROM {tbl};")
    count_row = cur.fetchone()
    assert count_row is not None and count_row[0] == 0, (
        f"{tbl}: unset app.current_org_id leaked rows!"
    )

    print(f"[PASS] {tbl:<26} | read=isolated | cross_write=blocked | cross_delete=0 | unset=0")
    return id_a, id_b


def run_probe(dsn: str) -> None:
    with psycopg.connect(_normalize_dsn(dsn)) as conn:
        ensure_nobypassrls_role(conn)
        with conn.cursor() as cur:
            verify_force_rls(cur)

            org_a = str(uuid.uuid4())
            org_b = str(uuid.uuid4())
            for oid, slug in ((org_a, f"rls-a-{org_a[:8]}"), (org_b, f"rls-b-{org_b[:8]}")):
                cur.execute(
                    "INSERT INTO organizations (id, name, slug) VALUES (%s, %s, %s);",
                    (oid, f"Org {slug}", slug),
                )

            case_a = str(uuid.uuid4())
            case_b = str(uuid.uuid4())
            for cid, oid, code in ((case_a, org_a, "HUNT-A1"), (case_b, org_b, "HUNT-B1")):
                cur.execute("SELECT set_config('app.current_org_id', %s, true);", (oid,))
                cur.execute(
                    "INSERT INTO hunt_cases (id, organization_id, case_code, title) "
                    "VALUES (%s, %s, %s, %s);",
                    (cid, oid, code, f"Case {code}"),
                )

            cur.execute(f"SET LOCAL ROLE {PROBE_ROLE};")

            probe_table(
                cur,
                "intel_requirements",
                org_a,
                org_b,
                lambda oid, tag: build_intel_req_insert(cur, oid, tag),
            )
            pb_a, pb_b = probe_table(
                cur,
                "investigation_playbooks",
                org_a,
                org_b,
                lambda oid, tag: (
                    "INSERT INTO investigation_playbooks "
                    "(organization_id, playbook_code, title, artifact_type, goal) "
                    "VALUES (%s, %s, %s, 'ip', 'Probe goal') RETURNING id",
                    [oid, f"PB-{tag}", f"Playbook {tag}"],
                ),
            )
            pb_map = {org_a: pb_a, org_b: pb_b}
            probe_table(
                cur,
                "playbook_runs",
                org_a,
                org_b,
                lambda oid, tag: (
                    "INSERT INTO playbook_runs (organization_id, playbook_id, target_value) "
                    "VALUES (%s, %s, %s) RETURNING id",
                    [oid, pb_map[oid], f"198.51.100.{10 if tag == 'A' else 20}"],
                ),
            )
            probe_table(
                cur,
                "org_assets",
                org_a,
                org_b,
                lambda oid, tag: (
                    "INSERT INTO org_assets "
                    "(organization_id, asset_code, asset_type, value, normalized_value) "
                    "VALUES (%s, %s, 'domain', %s, %s) RETURNING id",
                    [
                        oid,
                        f"AST-{tag}",
                        f"{tag.lower()}.example.gov.in",
                        f"{tag.lower()}.example.gov.in",
                    ],
                ),
            )
            probe_table(
                cur,
                "shift_handovers",
                org_a,
                org_b,
                lambda oid, tag: (
                    "INSERT INTO shift_handovers "
                    "(organization_id, handover_code, shift_label, summary) "
                    "VALUES (%s, %s, %s, 'Probe sitrep summary') RETURNING id",
                    [oid, f"SITREP-{tag}", f"Shift {tag}"],
                ),
            )
            probe_table(
                cur,
                "hunt_queue_items",
                org_a,
                org_b,
                lambda oid, tag: (
                    "INSERT INTO hunt_queue_items "
                    "(organization_id, queue_code, title, artifact_type, artifact_value) "
                    "VALUES (%s, %s, %s, 'ip', '203.0.113.9') RETURNING id",
                    [oid, f"HQ-{tag}", f"Lead {tag}"],
                ),
            )
            case_map = {org_a: case_a, org_b: case_b}
            probe_table(
                cur,
                "hunt_internal_searches",
                org_a,
                org_b,
                lambda oid, tag: (
                    "INSERT INTO hunt_internal_searches "
                    "(organization_id, hunt_case_id, platform, query_text) "
                    "VALUES (%s, %s, 'siem', %s) RETURNING id",
                    [oid, case_map[oid], f"index=proxy tag={tag}"],
                ),
            )
            probe_table(
                cur,
                "hunt_case_decisions",
                org_a,
                org_b,
                lambda oid, tag: (
                    "INSERT INTO hunt_case_decisions "
                    "(organization_id, hunt_case_id, verdict, rationale) "
                    "VALUES (%s, %s, 'malicious', %s) RETURNING id",
                    [oid, case_map[oid], f"Confirmed verdict {tag}"],
                ),
            )

        conn.rollback()
        print(
            "\nALL 8 TABLES PASSED NOBYPASSRLS 2-ORG ISOLATION (transaction rolled back cleanly)."
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify NOBYPASSRLS tenant isolation on THREATNEX tables (0034-0038)."
    )
    parser.add_argument(
        "--dsn",
        default=os.environ.get("DATABASE_URL") or os.environ.get("THREATNEX_DATABASE_URL"),
        help="PostgreSQL DSN (defaults to DATABASE_URL or THREATNEX_DATABASE_URL).",
    )
    args = parser.parse_args()
    if not args.dsn:
        print(
            "ERROR: Provide --dsn or set DATABASE_URL / THREATNEX_DATABASE_URL.",
            file=sys.stderr,
        )
        return 2
    run_probe(args.dsn)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
