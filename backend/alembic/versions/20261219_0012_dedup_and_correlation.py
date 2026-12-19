"""m17 deduplication and correlation tables with hybrid RLS

Revision ID: 20261219_0012
Revises: 20261219_0011
Create Date: 2026-12-19 09:58:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0012"
down_revision: str | Sequence[str] | None = "20261219_0011"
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


def _enable_hybrid_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY {table}_read ON {table} FOR SELECT USING ({_READ_EXPR})")
    op.execute(f"CREATE POLICY {table}_insert ON {table} FOR INSERT WITH CHECK ({_WRITE_EXPR})")
    op.execute(
        f"CREATE POLICY {table}_update ON {table} "
        f"FOR UPDATE USING ({_WRITE_EXPR}) WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(f"CREATE POLICY {table}_delete ON {table} FOR DELETE USING ({_WRITE_EXPR})")


def _disable_hybrid_rls(table: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS {table}_delete ON {table}")
    op.execute(f"DROP POLICY IF EXISTS {table}_update ON {table}")
    op.execute(f"DROP POLICY IF EXISTS {table}_insert ON {table}")
    op.execute(f"DROP POLICY IF EXISTS {table}_read ON {table}")
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def upgrade() -> None:
    op.create_table(
        "intelligence_correlations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("left_item_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("right_item_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("relation_type", sa.String(length=24), nullable=False),
        sa.Column("similarity_score", sa.Float(), nullable=False),
        sa.Column(
            "match_reasons",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "review_status",
            sa.String(length=24),
            server_default=sa.text("'auto_detected'"),
            nullable=False,
        ),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'hypothesis'"),
            nullable=False,
        ),
        sa.Column(
            "detector_version",
            sa.String(length=32),
            server_default=sa.text("'m17.1'"),
            nullable=False,
        ),
        sa.Column("reviewed_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.CheckConstraint("left_item_id < right_item_id", name="left_lt_right"),
        sa.CheckConstraint(
            "relation_type IN "
            "('exact_duplicate', 'near_duplicate', 'shared_ioc', 'shared_cve', 'shared_mitre')",
            name="relation_type_valid",
        ),
        sa.CheckConstraint(
            "similarity_score >= 0.0 AND similarity_score <= 1.0",
            name="similarity_score_range",
        ),
        sa.CheckConstraint(
            "review_status IN ('auto_detected', 'confirmed', 'dismissed')",
            name="review_status_valid",
        ),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_intelligence_correlations_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["left_item_id"],
            ["intelligence_items.id"],
            name="fk_intelligence_correlations_left_item_id_intelligence_items",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["right_item_id"],
            ["intelligence_items.id"],
            name="fk_intelligence_correlations_right_item_id_intelligence_items",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by_user_id"],
            ["users.id"],
            name="fk_intelligence_correlations_reviewed_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_correlations"),
    )
    op.create_index(
        "uq_intel_corr_shared_pair",
        "intelligence_correlations",
        ["left_item_id", "right_item_id"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NULL"),
    )
    op.create_index(
        "uq_intel_corr_org_pair",
        "intelligence_correlations",
        ["organization_id", "left_item_id", "right_item_id"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )
    op.create_index(
        "ix_intelligence_correlations_left_item_id",
        "intelligence_correlations",
        ["left_item_id"],
    )
    op.create_index(
        "ix_intelligence_correlations_right_item_id",
        "intelligence_correlations",
        ["right_item_id"],
    )
    op.create_index(
        "ix_intelligence_correlations_relation_type",
        "intelligence_correlations",
        ["relation_type"],
    )
    op.create_index(
        "ix_intelligence_correlations_review_status",
        "intelligence_correlations",
        ["review_status"],
    )
    op.create_index(
        "ix_intelligence_correlations_organization_id",
        "intelligence_correlations",
        ["organization_id"],
    )
    _enable_hybrid_rls("intelligence_correlations")

    op.create_table(
        "correlation_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("triggered_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("items_compared", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("links_created", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("links_updated", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "exact_duplicates_found",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("duration_ms", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("scope IN ('org', 'all')", name="scope_valid"),
        sa.CheckConstraint("status IN ('ok', 'error')", name="status_valid"),
        sa.CheckConstraint("items_compared >= 0", name="items_compared_non_negative"),
        sa.CheckConstraint("links_created >= 0", name="links_created_non_negative"),
        sa.CheckConstraint("links_updated >= 0", name="links_updated_non_negative"),
        sa.CheckConstraint(
            "exact_duplicates_found >= 0",
            name="exact_duplicates_found_non_negative",
        ),
        sa.CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_correlation_runs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["triggered_by_user_id"],
            ["users.id"],
            name="fk_correlation_runs_triggered_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_correlation_runs"),
    )
    op.create_index("ix_correlation_runs_started_at", "correlation_runs", ["started_at"])
    op.create_index(
        "ix_correlation_runs_organization_id",
        "correlation_runs",
        ["organization_id"],
    )
    _enable_hybrid_rls("correlation_runs")


def downgrade() -> None:
    _disable_hybrid_rls("correlation_runs")
    op.drop_index("ix_correlation_runs_organization_id", table_name="correlation_runs")
    op.drop_index("ix_correlation_runs_started_at", table_name="correlation_runs")
    op.drop_table("correlation_runs")

    _disable_hybrid_rls("intelligence_correlations")
    op.drop_index(
        "ix_intelligence_correlations_organization_id",
        table_name="intelligence_correlations",
    )
    op.drop_index(
        "ix_intelligence_correlations_review_status",
        table_name="intelligence_correlations",
    )
    op.drop_index(
        "ix_intelligence_correlations_relation_type",
        table_name="intelligence_correlations",
    )
    op.drop_index(
        "ix_intelligence_correlations_right_item_id",
        table_name="intelligence_correlations",
    )
    op.drop_index(
        "ix_intelligence_correlations_left_item_id",
        table_name="intelligence_correlations",
    )
    op.drop_index("uq_intel_corr_org_pair", table_name="intelligence_correlations")
    op.drop_index("uq_intel_corr_shared_pair", table_name="intelligence_correlations")
    op.drop_table("intelligence_correlations")
