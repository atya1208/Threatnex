"""v1.3.1 — Operational CTI schema: geo_tier links, backoff columns & watchlist_hits.

Revision ID: 20261225_0042
Revises: 20261225_0041
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261225_0042"
down_revision: str | Sequence[str] | None = "20261225_0041"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def upgrade() -> None:
    # 1. intel_requirements (M48)
    op.add_column(
        "intel_requirements",
        sa.Column(
            "geo_tier",
            sa.String(20),
            nullable=False,
            server_default=sa.text("'P3_GLOBAL'"),
        ),
    )
    op.create_check_constraint(
        "ck_intel_requirements_geo_tier",
        "intel_requirements",
        "geo_tier IN ('P1_INDIA', 'P2_NEIGHBOURS', 'P3_GLOBAL')",
    )
    op.add_column(
        "intel_requirements",
        sa.Column(
            "linked_hunt_case_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("hunt_cases.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "intel_requirements",
        sa.Column(
            "linked_report_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("threat_reports.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )

    # 2. org_assets (M50)
    op.add_column(
        "org_assets",
        sa.Column(
            "geo_tier",
            sa.String(20),
            nullable=False,
            server_default=sa.text("'P3_GLOBAL'"),
        ),
    )
    op.create_check_constraint(
        "ck_org_assets_geo_tier",
        "org_assets",
        "geo_tier IN ('P1_INDIA', 'P2_NEIGHBOURS', 'P3_GLOBAL')",
    )

    # 3. shift_handovers (M51)
    op.add_column(
        "shift_handovers",
        sa.Column(
            "carried_over_from_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("shift_handovers.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "shift_handovers",
        sa.Column(
            "geo_tier_summary",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )

    # 4. intelligence_sources (M47 backoff metadata)
    op.add_column(
        "intelligence_sources",
        sa.Column(
            "consecutive_failures",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.add_column(
        "intelligence_sources",
        sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=True),
    )

    # 5. watchlist_hits (strictly org-private FORCE RLS)
    op.create_table(
        "watchlist_hits",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "asset_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("org_assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_type", sa.String(24), nullable=False),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("matched_term", sa.Text(), nullable=False),
        sa.Column(
            "geo_tier",
            sa.String(20),
            nullable=False,
            server_default=sa.text("'P3_GLOBAL'"),
        ),
        sa.Column(
            "triage_status",
            sa.String(20),
            nullable=False,
            server_default=sa.text("'new'"),
        ),
        sa.Column(
            "assigned_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "linked_hunt_case_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("hunt_cases.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("dedup_hash", sa.String(64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "source_type IN ('intel_item', 'ioc', 'certin_advisory')",
            name="ck_watchlist_hits_source_type",
        ),
        sa.CheckConstraint(
            "geo_tier IN ('P1_INDIA', 'P2_NEIGHBOURS', 'P3_GLOBAL')",
            name="ck_watchlist_hits_geo_tier",
        ),
        sa.CheckConstraint(
            "triage_status IN ('new', 'triaging', 'escalated', 'dismissed')",
            name="ck_watchlist_hits_triage_status",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "dedup_hash",
            name="uq_watchlist_hits_org_dedup",
        ),
    )
    op.execute("ALTER TABLE watchlist_hits ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE watchlist_hits FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY watchlist_hits_tenant_isolation ON watchlist_hits FOR ALL "
        f"USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS watchlist_hits_tenant_isolation ON watchlist_hits")
    op.drop_table("watchlist_hits")

    op.drop_column("intelligence_sources", "next_retry_at")
    op.drop_column("intelligence_sources", "consecutive_failures")

    op.drop_column("shift_handovers", "geo_tier_summary")
    op.drop_column("shift_handovers", "carried_over_from_id")

    op.drop_constraint("ck_org_assets_geo_tier", "org_assets", type_="check")
    op.drop_column("org_assets", "geo_tier")

    op.drop_column("intel_requirements", "linked_report_id")
    op.drop_column("intel_requirements", "linked_hunt_case_id")
    op.drop_constraint("ck_intel_requirements_geo_tier", "intel_requirements", type_="check")
    op.drop_column("intel_requirements", "geo_tier")
