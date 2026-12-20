"""m11 intelligence source registry with hybrid shared/org-scoped rls

Revision ID: 20261219_0006
Revises: 20261219_0005
Create Date: 2026-12-19 06:42:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0006"
down_revision: str | Sequence[str] | None = "20261219_0005"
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
        "intelligence_sources",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column(
            "region",
            sa.String(length=64),
            server_default=sa.text("'global'"),
            nullable=False,
        ),
        sa.Column(
            "is_enabled",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "poll_interval_minutes",
            sa.Integer(),
            server_default=sa.text("60"),
            nullable=False,
        ),
        sa.Column(
            "reliability_tier",
            sa.String(length=32),
            server_default=sa.text("'F_cannot_be_judged'"),
            nullable=False,
        ),
        sa.Column("reliability_notes", sa.Text(), nullable=True),
        sa.Column("last_fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "last_status",
            sa.String(length=24),
            server_default=sa.text("'never_fetched'"),
            nullable=False,
        ),
        sa.Column("last_error", sa.Text(), nullable=True),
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
        sa.CheckConstraint("btrim(url) <> ''", name="url_not_blank"),
        sa.CheckConstraint(
            "source_type IN ('rss', 'atom', 'json_api', 'advisory_feed', 'manual')",
            name="source_type_valid",
        ),
        sa.CheckConstraint(
            "category IN ('cert_advisory', 'news', 'vulnerability', 'threat_research', 'ioc_feed')",
            name="category_valid",
        ),
        sa.CheckConstraint(
            "poll_interval_minutes >= 15 AND poll_interval_minutes <= 10080",
            name="poll_interval_range",
        ),
        sa.CheckConstraint(
            "reliability_tier IN ("
            "'A_completely_reliable', 'B_usually_reliable', 'C_fairly_reliable', "
            "'D_not_usually_reliable', 'E_unreliable', 'F_cannot_be_judged')",
            name="reliability_tier_valid",
        ),
        sa.CheckConstraint(
            "last_status IN ('never_fetched', 'ok', 'error', 'rate_limited')",
            name="last_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_intelligence_sources_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_intelligence_sources_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_sources"),
    )

    op.create_index(
        "ix_intelligence_sources_organization_id",
        "intelligence_sources",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_intelligence_sources_category_type",
        "intelligence_sources",
        ["category", "source_type"],
        unique=False,
    )
    op.create_index(
        "ix_intelligence_sources_is_enabled",
        "intelligence_sources",
        ["is_enabled"],
        unique=False,
    )
    op.create_index(
        "uq_intelligence_sources_shared_url",
        "intelligence_sources",
        [sa.text("lower(url)")],
        unique=True,
        postgresql_where=sa.text("organization_id IS NULL"),
    )
    op.create_index(
        "uq_intelligence_sources_org_url",
        "intelligence_sources",
        ["organization_id", sa.text("lower(url)")],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )

    op.execute("ALTER TABLE intelligence_sources ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE intelligence_sources FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY intelligence_sources_read ON intelligence_sources "
        f"FOR SELECT USING ({_READ_EXPR})"
    )
    op.execute(
        "CREATE POLICY intelligence_sources_insert ON intelligence_sources "
        f"FOR INSERT WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        "CREATE POLICY intelligence_sources_update ON intelligence_sources "
        f"FOR UPDATE USING ({_WRITE_EXPR}) WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        "CREATE POLICY intelligence_sources_delete ON intelligence_sources "
        f"FOR DELETE USING ({_WRITE_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS intelligence_sources_delete ON intelligence_sources")
    op.execute("DROP POLICY IF EXISTS intelligence_sources_update ON intelligence_sources")
    op.execute("DROP POLICY IF EXISTS intelligence_sources_insert ON intelligence_sources")
    op.execute("DROP POLICY IF EXISTS intelligence_sources_read ON intelligence_sources")
    op.execute("ALTER TABLE intelligence_sources NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE intelligence_sources DISABLE ROW LEVEL SECURITY")
    op.drop_index("uq_intelligence_sources_org_url", table_name="intelligence_sources")
    op.drop_index("uq_intelligence_sources_shared_url", table_name="intelligence_sources")
    op.drop_index("ix_intelligence_sources_is_enabled", table_name="intelligence_sources")
    op.drop_index("ix_intelligence_sources_category_type", table_name="intelligence_sources")
    op.drop_index("ix_intelligence_sources_organization_id", table_name="intelligence_sources")
    op.drop_table("intelligence_sources")
