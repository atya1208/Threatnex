"""m15 native postgresql fts gin indexes and org-private saved searches

Revision ID: 20261219_0010
Revises: 20261219_0009
Create Date: 2026-12-19 07:10:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0010"
down_revision: str | Sequence[str] | None = "20261219_0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = (
    "organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
)


def upgrade() -> None:
    op.execute(
        "CREATE INDEX ix_intelligence_items_fts ON intelligence_items USING gin ("
        "to_tsvector('english', coalesce(title, '') || ' ' || "
        "coalesce(summary, '') || ' ' || coalesce(source_name_snapshot, '')))"
    )
    op.execute(
        "CREATE INDEX ix_certin_advisories_fts ON certin_advisories USING gin ("
        "to_tsvector('english', coalesce(advisory_id, '') || ' ' || "
        "coalesce(title, '') || ' ' || coalesce(summary, '')))"
    )

    op.create_table(
        "saved_searches",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("query_text", sa.String(length=256), nullable=True),
        sa.Column(
            "filters",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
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
        sa.CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_saved_searches_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_saved_searches_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_saved_searches"),
    )
    op.create_index(
        "ix_saved_searches_org_created_at",
        "saved_searches",
        ["organization_id", "created_at"],
    )
    op.create_index(
        "ix_saved_searches_owner_user_id",
        "saved_searches",
        ["owner_user_id"],
    )

    op.execute("ALTER TABLE saved_searches ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE saved_searches FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY saved_searches_tenant_isolation ON saved_searches "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS saved_searches_tenant_isolation ON saved_searches")
    op.execute("ALTER TABLE saved_searches NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE saved_searches DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_saved_searches_owner_user_id", table_name="saved_searches")
    op.drop_index("ix_saved_searches_org_created_at", table_name="saved_searches")
    op.drop_table("saved_searches")

    op.execute("DROP INDEX IF EXISTS ix_certin_advisories_fts")
    op.execute("DROP INDEX IF EXISTS ix_intelligence_items_fts")
