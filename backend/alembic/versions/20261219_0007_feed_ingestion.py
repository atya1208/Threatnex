"""m12 feed ingestion items and fetch run history with hybrid rls

Revision ID: 20261219_0007
Revises: 20261219_0006
Create Date: 2026-12-19 06:48:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0007"
down_revision: str | Sequence[str] | None = "20261219_0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_READ_EXPR = (
    "organization_id IS NULL "
    "OR organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
)
_WRITE_EXPR = (
    "(organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid) "
    "OR (organization_id IS NULL "
    "AND current_setting('app.current_user_role', true) = 'admin')"
)


def upgrade() -> None:
    op.create_table(
        "intelligence_items",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_name_snapshot", sa.String(length=160), nullable=False),
        sa.Column("external_id", sa.String(length=512), nullable=True),
        sa.Column("canonical_url", sa.String(length=2048), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column(
            "raw_categories",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "collected_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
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
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint("btrim(canonical_url) <> ''", name="canonical_url_not_blank"),
        sa.CheckConstraint(
            "btrim(source_name_snapshot) <> ''",
            name="source_name_snapshot_not_blank",
        ),
        sa.CheckConstraint("content_hash ~ '^[0-9a-f]{64}$'", name="content_hash_hex"),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_intelligence_items_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["intelligence_sources.id"],
            name="fk_intelligence_items_source_id_intelligence_sources",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_items"),
        sa.UniqueConstraint(
            "source_id",
            "canonical_url",
            name="uq_intelligence_items_source_canonical_url",
        ),
    )
    op.create_index(
        "ix_intelligence_items_collected_at",
        "intelligence_items",
        ["collected_at"],
        unique=False,
    )
    op.create_index(
        "ix_intelligence_items_published_at",
        "intelligence_items",
        ["published_at"],
        unique=False,
    )
    op.create_index(
        "ix_intelligence_items_source_id",
        "intelligence_items",
        ["source_id"],
        unique=False,
    )
    op.create_index(
        "ix_intelligence_items_organization_id",
        "intelligence_items",
        ["organization_id"],
        unique=False,
    )

    op.create_table(
        "feed_fetch_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("triggered_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("items_fetched", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("items_created", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("items_skipped", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("duration_ms", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('ok', 'error', 'rate_limited', 'ssrf_blocked')",
            name="status_valid",
        ),
        sa.CheckConstraint("items_fetched >= 0", name="items_fetched_non_negative"),
        sa.CheckConstraint("items_created >= 0", name="items_created_non_negative"),
        sa.CheckConstraint("items_skipped >= 0", name="items_skipped_non_negative"),
        sa.CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_feed_fetch_runs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["intelligence_sources.id"],
            name="fk_feed_fetch_runs_source_id_intelligence_sources",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["triggered_by_user_id"],
            ["users.id"],
            name="fk_feed_fetch_runs_triggered_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_feed_fetch_runs"),
    )
    op.create_index(
        "ix_feed_fetch_runs_source_started",
        "feed_fetch_runs",
        ["source_id", "started_at"],
        unique=False,
    )
    op.create_index(
        "ix_feed_fetch_runs_organization_id",
        "feed_fetch_runs",
        ["organization_id"],
        unique=False,
    )

    for table in ("intelligence_items", "feed_fetch_runs"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_read ON {table} FOR SELECT USING ({_READ_EXPR})")
        op.execute(f"CREATE POLICY {table}_insert ON {table} FOR INSERT WITH CHECK ({_WRITE_EXPR})")
        op.execute(
            f"CREATE POLICY {table}_update ON {table} "
            f"FOR UPDATE USING ({_WRITE_EXPR}) WITH CHECK ({_WRITE_EXPR})"
        )
        op.execute(f"CREATE POLICY {table}_delete ON {table} FOR DELETE USING ({_WRITE_EXPR})")


def downgrade() -> None:
    for table in ("feed_fetch_runs", "intelligence_items"):
        op.execute(f"DROP POLICY IF EXISTS {table}_delete ON {table}")
        op.execute(f"DROP POLICY IF EXISTS {table}_update ON {table}")
        op.execute(f"DROP POLICY IF EXISTS {table}_insert ON {table}")
        op.execute(f"DROP POLICY IF EXISTS {table}_read ON {table}")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")

    op.drop_index("ix_feed_fetch_runs_organization_id", table_name="feed_fetch_runs")
    op.drop_index("ix_feed_fetch_runs_source_started", table_name="feed_fetch_runs")
    op.drop_table("feed_fetch_runs")

    op.drop_index("ix_intelligence_items_organization_id", table_name="intelligence_items")
    op.drop_index("ix_intelligence_items_source_id", table_name="intelligence_items")
    op.drop_index("ix_intelligence_items_published_at", table_name="intelligence_items")
    op.drop_index("ix_intelligence_items_collected_at", table_name="intelligence_items")
    op.drop_table("intelligence_items")
