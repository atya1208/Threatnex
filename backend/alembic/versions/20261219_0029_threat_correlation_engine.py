"""m29 threat correlation engine cross-entity links and runs with hybrid RLS

Revision ID: 20261219_0029
Revises: 20261219_0028
Create Date: 2026-12-19 16:30:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0029"
down_revision: str | Sequence[str] | None = "20261219_0028"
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

_ENTITY_TYPES_SQL = (
    "'ioc', 'threat_actor', 'malware', 'campaign', 'vulnerability', "
    "'certin_advisory', 'intel_item', 'mitre_technique'"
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
    for suffix in ("delete", "update", "insert", "read"):
        op.execute(f"DROP POLICY IF EXISTS {table}_{suffix} ON {table}")
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def upgrade() -> None:
    # 1. entity_correlations (hybrid RLS; strict no-leak scoping)
    op.create_table(
        "entity_correlations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("left_entity_type", sa.String(length=32), nullable=False),
        sa.Column("right_entity_type", sa.String(length=32), nullable=False),
        sa.Column("left_entity_key", sa.String(length=160), nullable=False),
        sa.Column("right_entity_key", sa.String(length=160), nullable=False),
        sa.Column("left_entity_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("right_entity_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("left_label_snapshot", sa.Text(), nullable=False),
        sa.Column("right_label_snapshot", sa.Text(), nullable=False),
        sa.Column("relation_type", sa.String(length=32), nullable=False),
        sa.Column("correlation_score", sa.Float(), nullable=False),
        sa.Column(
            "match_reasons",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "provenance_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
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
            server_default=sa.text("'m29.1'"),
            nullable=False,
        ),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.CheckConstraint(
            f"left_entity_type IN ({_ENTITY_TYPES_SQL})",
            name="left_type_valid",
        ),
        sa.CheckConstraint(
            f"right_entity_type IN ({_ENTITY_TYPES_SQL})",
            name="right_type_valid",
        ),
        sa.CheckConstraint("btrim(left_entity_key) <> ''", name="left_key_not_blank"),
        sa.CheckConstraint("btrim(right_entity_key) <> ''", name="right_key_not_blank"),
        sa.CheckConstraint("left_entity_key < right_entity_key", name="canonical_pair_order"),
        sa.CheckConstraint("btrim(left_label_snapshot) <> ''", name="left_label_not_blank"),
        sa.CheckConstraint("btrim(right_label_snapshot) <> ''", name="right_label_not_blank"),
        sa.CheckConstraint(
            "(left_entity_type <> 'ioc' AND right_entity_type <> 'ioc') "
            "OR organization_id IS NOT NULL",
            name="ioc_never_shared",
        ),
        sa.CheckConstraint(
            "relation_type IN ('direct_evidence', 'shared_ioc', 'shared_cve', "
            "'shared_mitre_overlap', 'shared_intel_item', 'shared_certin_advisory', "
            "'co_referenced', 'analyst_linked')",
            name="relation_type_valid",
        ),
        sa.CheckConstraint(
            "correlation_score >= 0.0 AND correlation_score <= 1.0",
            name="score_range",
        ),
        sa.CheckConstraint(
            "review_status IN ('auto_detected', 'confirmed', 'dismissed')",
            name="review_status_valid",
        ),
        sa.CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        sa.CheckConstraint("btrim(detector_version) <> ''", name="version_not_blank"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_entity_correlations_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_entity_correlations_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by_user_id"],
            ["users.id"],
            name="fk_entity_correlations_reviewed_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_entity_correlations"),
    )
    op.create_index(
        "uq_entity_corr_shared_pair",
        "entity_correlations",
        ["left_entity_key", "right_entity_key"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NULL"),
    )
    op.create_index(
        "uq_entity_corr_org_pair",
        "entity_correlations",
        ["organization_id", "left_entity_key", "right_entity_key"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )
    op.create_index("ix_entity_corr_left_key", "entity_correlations", ["left_entity_key"])
    op.create_index("ix_entity_corr_right_key", "entity_correlations", ["right_entity_key"])
    op.create_index("ix_entity_corr_relation_type", "entity_correlations", ["relation_type"])
    op.create_index("ix_entity_corr_review_status", "entity_correlations", ["review_status"])
    op.create_index(
        "ix_entity_corr_org_score",
        "entity_correlations",
        ["organization_id", "correlation_score"],
    )
    _enable_hybrid_rls("entity_correlations")

    # 2. entity_correlation_runs (hybrid RLS)
    op.create_table(
        "entity_correlation_runs",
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
        sa.Column(
            "entities_scanned",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "links_created",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "links_updated",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "direct_links_found",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "derived_links_found",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "duration_ms",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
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
        sa.CheckConstraint("entities_scanned >= 0", name="entities_scanned_nn"),
        sa.CheckConstraint("links_created >= 0", name="links_created_nn"),
        sa.CheckConstraint("links_updated >= 0", name="links_updated_nn"),
        sa.CheckConstraint("direct_links_found >= 0", name="direct_links_nn"),
        sa.CheckConstraint("derived_links_found >= 0", name="derived_links_nn"),
        sa.CheckConstraint("duration_ms >= 0", name="duration_ms_nn"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_entity_correlation_runs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["triggered_by_user_id"],
            ["users.id"],
            name="fk_entity_correlation_runs_triggered_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_entity_correlation_runs"),
    )
    op.create_index(
        "ix_entity_corr_runs_org_started",
        "entity_correlation_runs",
        ["organization_id", "started_at"],
    )
    op.create_index("ix_entity_corr_runs_status", "entity_correlation_runs", ["status"])
    _enable_hybrid_rls("entity_correlation_runs")


def downgrade() -> None:
    _disable_hybrid_rls("entity_correlation_runs")
    op.drop_index("ix_entity_corr_runs_status", table_name="entity_correlation_runs")
    op.drop_index("ix_entity_corr_runs_org_started", table_name="entity_correlation_runs")
    op.drop_table("entity_correlation_runs")

    _disable_hybrid_rls("entity_correlations")
    op.drop_index("ix_entity_corr_org_score", table_name="entity_correlations")
    op.drop_index("ix_entity_corr_review_status", table_name="entity_correlations")
    op.drop_index("ix_entity_corr_relation_type", table_name="entity_correlations")
    op.drop_index("ix_entity_corr_right_key", table_name="entity_correlations")
    op.drop_index("ix_entity_corr_left_key", table_name="entity_correlations")
    op.drop_index("uq_entity_corr_org_pair", table_name="entity_correlations")
    op.drop_index("uq_entity_corr_shared_pair", table_name="entity_correlations")
    op.drop_table("entity_correlations")
