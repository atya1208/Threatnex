"""m40 m41 stix 2.1 import export and taxii 2.1 integration with org-private RLS

Revision ID: 20261219_0031
Revises: 20261219_0030
Create Date: 2026-12-19 18:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0031"
down_revision: str | Sequence[str] | None = "20261219_0030"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def _enable_tenant_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY {table}_tenant_isolation ON {table} "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def _disable_tenant_rls(table: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table}")
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def upgrade() -> None:
    # 1. taxii_connections (strictly org-private FORCE RLS)
    op.create_table(
        "taxii_connections",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("api_root_url", sa.Text(), nullable=False),
        sa.Column("collection_id", sa.String(length=128), nullable=False),
        sa.Column(
            "auth_mode",
            sa.String(length=24),
            server_default=sa.text("'none'"),
            nullable=False,
        ),
        sa.Column("secret_env_var_name", sa.String(length=128), nullable=True),
        sa.Column(
            "is_enabled",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "poll_interval_minutes",
            sa.Integer(),
            server_default=sa.text("60"),
            nullable=False,
        ),
        sa.Column("last_added_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "last_status",
            sa.String(length=24),
            server_default=sa.text("'never'"),
            nullable=False,
        ),
        sa.Column("last_polled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_summary", sa.String(length=240), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        sa.CheckConstraint("btrim(api_root_url) <> ''", name="url_not_blank"),
        sa.CheckConstraint("btrim(collection_id) <> ''", name="collection_not_blank"),
        sa.CheckConstraint(
            "auth_mode IN ('none', 'basic_env', 'bearer_env')",
            name="auth_mode_valid",
        ),
        sa.CheckConstraint(
            "secret_env_var_name IS NULL OR secret_env_var_name ~ '^[A-Z][A-Z0-9_]{2,63}$'",
            name="env_var_format",
        ),
        sa.CheckConstraint(
            "poll_interval_minutes >= 15 AND poll_interval_minutes <= 10080",
            name="poll_interval_range",
        ),
        sa.CheckConstraint(
            "last_status IN ('never', 'ok', 'error', 'disabled')",
            name="last_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_taxii_connections_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_taxii_connections_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_taxii_connections"),
    )
    op.create_index(
        "uq_taxii_conn_org_name",
        "taxii_connections",
        ["organization_id", "name"],
        unique=True,
    )
    op.create_index(
        "ix_taxii_conn_org_enabled",
        "taxii_connections",
        ["organization_id", "is_enabled"],
    )
    _enable_tenant_rls("taxii_connections")

    # 2. stix_exchange_runs (strictly org-private FORCE RLS)
    op.create_table(
        "stix_exchange_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("direction", sa.String(length=24), nullable=False),
        sa.Column("connection_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column(
            "objects_total",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "objects_imported",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "objects_skipped",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "objects_exported",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("bundle_id", sa.String(length=128), nullable=True),
        sa.Column("error_summary", sa.String(length=240), nullable=True),
        sa.Column("triggered_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "direction IN ('import', 'export', 'taxii_poll')",
            name="direction_valid",
        ),
        sa.CheckConstraint("status IN ('ok', 'partial', 'error')", name="status_valid"),
        sa.CheckConstraint("objects_total >= 0", name="objects_total_nn"),
        sa.CheckConstraint("objects_imported >= 0", name="objects_imported_nn"),
        sa.CheckConstraint("objects_skipped >= 0", name="objects_skipped_nn"),
        sa.CheckConstraint("objects_exported >= 0", name="objects_exported_nn"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_stix_exchange_runs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["connection_id"],
            ["taxii_connections.id"],
            name="fk_stix_exchange_runs_connection_id_taxii_connections",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["triggered_by_user_id"],
            ["users.id"],
            name="fk_stix_exchange_runs_triggered_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_stix_exchange_runs"),
    )
    op.create_index(
        "ix_stix_runs_org_created",
        "stix_exchange_runs",
        ["organization_id", "created_at"],
    )
    _enable_tenant_rls("stix_exchange_runs")


def downgrade() -> None:
    _disable_tenant_rls("stix_exchange_runs")
    op.drop_index("ix_stix_runs_org_created", table_name="stix_exchange_runs")
    op.drop_table("stix_exchange_runs")

    _disable_tenant_rls("taxii_connections")
    op.drop_index("ix_taxii_conn_org_enabled", table_name="taxii_connections")
    op.drop_index("uq_taxii_conn_org_name", table_name="taxii_connections")
    op.drop_table("taxii_connections")
