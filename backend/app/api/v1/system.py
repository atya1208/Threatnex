from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import CheckConstraint, ForeignKeyConstraint, PrimaryKeyConstraint, UniqueConstraint
from sqlalchemy.dialects import postgresql

from app.core.config import Settings
from app.core.logging import request_id_ctx
from app.db import Base

router = APIRouter(prefix="/system", tags=["System"])

BACKEND_DIR = Path(__file__).resolve().parents[3]
PG_DIALECT = postgresql.dialect()


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _current_request_id(request: Request) -> str:
    state_id = getattr(request.state, "request_id", None)
    if isinstance(state_id, str) and state_id:
        return state_id
    return request_id_ctx.get()


def _inspect_migrations() -> dict[str, Any]:
    alembic_ini = BACKEND_DIR / "alembic.ini"
    alembic_dir = BACKEND_DIR / "alembic"
    if not alembic_ini.exists() or not alembic_dir.exists():
        return {
            "head_revision": None,
            "total_revisions": 0,
            "revisions": [],
            "live_state": "unavailable",
        }

    cfg = AlembicConfig(str(alembic_ini))
    cfg.set_main_option("script_location", str(alembic_dir))
    script = ScriptDirectory.from_config(cfg)
    heads = set(script.get_heads())
    revisions: list[dict[str, Any]] = []
    for rev in script.walk_revisions(base="base", head="heads"):
        down_rev = rev.down_revision
        if isinstance(down_rev, tuple):
            down_value: str | list[str] | None = list(down_rev)
        else:
            down_value = down_rev
        revisions.append(
            {
                "revision": rev.revision,
                "down_revision": down_value,
                "description": (rev.doc or "").strip() or "No description",
                "is_head": rev.revision in heads,
            }
        )

    return {
        "head_revision": sorted(heads)[0] if heads else None,
        "total_revisions": len(revisions),
        "revisions": revisions,
        "live_state": "not_verified_live",
    }


def _constraint_summary(constraint: Any) -> dict[str, Any] | None:
    if isinstance(constraint, PrimaryKeyConstraint):
        cols = [col.name for col in constraint.columns]
        return {
            "name": str(constraint.name) if constraint.name else None,
            "type": "PRIMARY KEY",
            "definition": f"PRIMARY KEY ({', '.join(cols)})",
        }
    if isinstance(constraint, UniqueConstraint):
        cols = [col.name for col in constraint.columns]
        return {
            "name": str(constraint.name) if constraint.name else None,
            "type": "UNIQUE",
            "definition": f"UNIQUE ({', '.join(cols)})",
        }
    if isinstance(constraint, ForeignKeyConstraint):
        local_cols = [elem.parent.name for elem in constraint.elements]
        remote_cols = [
            f"{elem.column.table.name}.{elem.column.name}" for elem in constraint.elements
        ]
        ondelete = f" ON DELETE {constraint.ondelete}" if constraint.ondelete else ""
        return {
            "name": str(constraint.name) if constraint.name else None,
            "type": "FOREIGN KEY",
            "definition": f"({', '.join(local_cols)}) -> ({', '.join(remote_cols)}){ondelete}",
        }
    if isinstance(constraint, CheckConstraint):
        sqltext = str(constraint.sqltext.compile(dialect=PG_DIALECT))
        return {
            "name": str(constraint.name) if constraint.name else None,
            "type": "CHECK",
            "definition": sqltext,
        }
    return None


def _inspect_tables() -> list[dict[str, Any]]:
    tables: list[dict[str, Any]] = []
    for table_name in sorted(Base.metadata.tables.keys()):
        table = Base.metadata.tables[table_name]
        columns: list[dict[str, Any]] = []
        for col in table.columns:
            server_default = None
            if (
                col.server_default is not None
                and getattr(col.server_default, "arg", None) is not None
            ):
                server_default = str(col.server_default.arg)
            fk_targets = sorted(fk.target_fullname for fk in col.foreign_keys)
            columns.append(
                {
                    "name": col.name,
                    "type": str(col.type.compile(dialect=PG_DIALECT)),
                    "nullable": bool(col.nullable),
                    "primary_key": bool(col.primary_key),
                    "server_default": server_default,
                    "foreign_keys": fk_targets,
                }
            )

        constraints: list[dict[str, Any]] = []
        for constraint in table.constraints:
            summary = _constraint_summary(constraint)
            if summary is not None:
                constraints.append(summary)
        constraints.sort(key=lambda item: (item["type"], item["name"] or ""))

        indexes: list[dict[str, Any]] = []
        for index in sorted(table.indexes, key=lambda idx: idx.name or ""):
            indexes.append(
                {
                    "name": index.name,
                    "columns": [col.name for col in index.columns],
                    "unique": bool(index.unique),
                }
            )

        tables.append(
            {
                "name": table_name,
                "column_count": len(columns),
                "columns": columns,
                "constraints": constraints,
                "indexes": indexes,
            }
        )
    return tables


def _inspect_database_config(settings: Settings) -> dict[str, Any]:
    dialect: str | None = None
    if settings.database_url is not None:
        dialect = urlsplit(settings.database_url.get_secret_value()).scheme or None
    return {
        "configured": settings.database_configured,
        "dialect": dialect,
        "masked_url": settings.masked_database_url,
        "pool_size": settings.database_pool_size,
        "max_overflow": settings.database_max_overflow,
        "pool_timeout_seconds": settings.database_pool_timeout,
        "pool_recycle_seconds": settings.database_pool_recycle,
        "connect_timeout_seconds": settings.database_connect_timeout,
    }


@router.get("/schema")
async def system_schema(request: Request) -> JSONResponse:
    """Read-only inspector for declared ORM schema, Alembic chain, and masked DB pool config.

    Never connects to PostgreSQL and never exposes raw connection strings or credentials.
    """
    settings: Settings = request.app.state.settings
    request_id = _current_request_id(request)
    payload: dict[str, Any] = {
        "app": settings.app_name,
        "version": settings.app_version,
        "environment": settings.env,
        "source": "declared_metadata",
        "database_config": _inspect_database_config(settings),
        "migrations": _inspect_migrations(),
        "tables": _inspect_tables(),
        "timestamp_utc": _utc_now(),
        "request_id": request_id,
    }
    return JSONResponse(
        status_code=200,
        content=payload,
        headers={"X-Request-ID": request_id},
    )
