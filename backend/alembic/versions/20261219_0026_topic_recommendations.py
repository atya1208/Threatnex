"""p4 intelligence topic recommender and user interest preferences with org-private RLS

Revision ID: 20261219_0026
Revises: 20261219_0025
Create Date: 2026-12-19 15:40:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0026"
down_revision: str | Sequence[str] | None = "20261219_0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = (
    "organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
)


def _enable_org_rls(table: str, policy_name: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY {policy_name} ON {table} "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def _disable_org_rls(table: str, policy_name: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS {policy_name} ON {table}")
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def upgrade() -> None:
    # 1. Extend user_settings with analyst intelligence interest preferences
    op.add_column(
        "user_settings",
        sa.Column(
            "preferred_sectors",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column(
        "user_settings",
        sa.Column(
            "preferred_regions",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )

    # 2. topic_recommendations (strictly org-private RLS)
    op.create_table(
        "topic_recommendations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("generated_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("dedup_key", sa.String(length=180), nullable=False),
        sa.Column("category", sa.String(length=40), nullable=False),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("why_suggested", sa.Text(), nullable=False),
        sa.Column("relevance_score", sa.Integer(), nullable=False),
        sa.Column(
            "severity",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("source_reliability", sa.String(length=1), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'hypothesis'"),
            nullable=False,
        ),
        sa.Column(
            "data_freshness",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("date_range_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("date_range_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "sectors",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "regions",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "trigger_entities",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "suggested_questions",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "recommended_pivots",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("recommended_template_key", sa.String(length=64), nullable=False),
        sa.Column("limitations", sa.Text(), nullable=True),
        sa.Column(
            "signal_breakdown",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "engine_version",
            sa.String(length=32),
            server_default=sa.text("'p4.1'"),
            nullable=False,
        ),
        sa.Column(
            "generated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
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
        sa.CheckConstraint("btrim(dedup_key) <> ''", name="dedup_not_blank"),
        sa.CheckConstraint(
            "category IN ('threat_actor_apt', 'malware_rat_loader', "
            "'ransomware_extortion', 'phishing_fraud_bec', "
            "'vulnerability_exploitation', 'ioc_infrastructure', "
            "'campaign_intelligence', 'sector_geography', 'cloud_identity', "
            "'threat_hunting_detection', 'certin_gov_advisory', "
            "'strategic_executive_brief')",
            name="category_valid",
        ),
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint("btrim(why_suggested) <> ''", name="why_not_blank"),
        sa.CheckConstraint(
            "relevance_score >= 0 AND relevance_score <= 100",
            name="relevance_range",
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="severity_valid",
        ),
        sa.CheckConstraint(
            "source_reliability IS NULL OR source_reliability IN ('A', 'B', 'C', 'D', 'E', 'F')",
            name="reliability_valid",
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 90", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        sa.CheckConstraint(
            "data_freshness IN ('fresh', 'aging', 'stale', 'unknown')",
            name="freshness_valid",
        ),
        sa.CheckConstraint(
            "date_range_start IS NULL OR date_range_end IS NULL "
            "OR date_range_end >= date_range_start",
            name="date_window_valid",
        ),
        sa.CheckConstraint(
            "btrim(recommended_template_key) <> ''",
            name="template_not_blank",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_topic_recommendations_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["generated_by_user_id"],
            ["users.id"],
            name="fk_topic_recommendations_generated_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_topic_recommendations"),
    )
    op.create_index(
        "uq_topic_recs_org_dedup",
        "topic_recommendations",
        ["organization_id", "dedup_key"],
        unique=True,
    )
    op.create_index(
        "ix_topic_recs_org_cat_score",
        "topic_recommendations",
        ["organization_id", "category", "relevance_score"],
    )
    op.create_index(
        "ix_topic_recs_org_generated_at",
        "topic_recommendations",
        ["organization_id", "generated_at"],
    )
    _enable_org_rls("topic_recommendations", "topic_recommendations_tenant_isolation")

    # 3. topic_recommendation_decisions (strictly org-private RLS, org-shared triage state)
    op.create_table(
        "topic_recommendation_decisions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recommendation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("linked_hunt_case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("linked_report_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("linked_bookmark_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "decided_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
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
        sa.CheckConstraint(
            "decision IN ('accepted', 'dismissed', 'bookmarked', "
            "'converted_to_hunt', 'converted_to_report')",
            name="decision_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_topic_recommendation_decisions_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["recommendation_id"],
            ["topic_recommendations.id"],
            name="fk_topic_recommendation_decisions_recommendation_id_topic_recs",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_topic_recommendation_decisions_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["linked_hunt_case_id"],
            ["hunt_cases.id"],
            name="fk_topic_recommendation_decisions_linked_hunt_case_id_hunt",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["linked_report_id"],
            ["threat_reports.id"],
            name="fk_topic_recommendation_decisions_linked_report_id_reports",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["linked_bookmark_id"],
            ["intelligence_bookmarks.id"],
            name="fk_topic_recommendation_decisions_linked_bookmark_id_bm",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_topic_recommendation_decisions"),
    )
    op.create_index(
        "uq_topic_rec_decisions_org_rec",
        "topic_recommendation_decisions",
        ["organization_id", "recommendation_id"],
        unique=True,
    )
    op.create_index(
        "ix_topic_rec_decisions_org_dec_at",
        "topic_recommendation_decisions",
        ["organization_id", "decision", "decided_at"],
    )
    _enable_org_rls("topic_recommendation_decisions", "topic_rec_decisions_tenant_isolation")


def downgrade() -> None:
    _disable_org_rls("topic_recommendation_decisions", "topic_rec_decisions_tenant_isolation")
    op.drop_index("ix_topic_rec_decisions_org_dec_at", table_name="topic_recommendation_decisions")
    op.drop_index("uq_topic_rec_decisions_org_rec", table_name="topic_recommendation_decisions")
    op.drop_table("topic_recommendation_decisions")

    _disable_org_rls("topic_recommendations", "topic_recommendations_tenant_isolation")
    op.drop_index("ix_topic_recs_org_generated_at", table_name="topic_recommendations")
    op.drop_index("ix_topic_recs_org_cat_score", table_name="topic_recommendations")
    op.drop_index("uq_topic_recs_org_dedup", table_name="topic_recommendations")
    op.drop_table("topic_recommendations")

    op.drop_column("user_settings", "preferred_regions")
    op.drop_column("user_settings", "preferred_sectors")
