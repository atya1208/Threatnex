"""m18 org-private intelligence_bookmarks table with strict tenant RLS

Revision ID: 20261219_0013
Revises: 20261219_0012
Create Date: 2026-12-19 10:02:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0013"
down_revision: str | Sequence[str] | None = "20261219_0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "intelligence_bookmarks",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("record_type", sa.String(length=24), nullable=False),
        sa.Column("intel_item_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("certin_advisory_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title_snapshot", sa.Text(), nullable=False),
        sa.Column("source_name_snapshot", sa.String(length=255), nullable=False),
        sa.Column("original_url_snapshot", sa.Text(), nullable=False),
        sa.Column("published_at_snapshot", sa.DateTime(timezone=True), nullable=True),
        sa.Column("collected_at_snapshot", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "tags",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "classification",
            sa.String(length=24),
            server_default=sa.text("'tlp_green'"),
            nullable=False,
        ),
        sa.Column(
            "priority",
            sa.String(length=16),
            server_default=sa.text("'medium'"),
            nullable=False,
        ),
        sa.Column(
            "folder",
            sa.String(length=64),
            server_default=sa.text("'general'"),
            nullable=False,
        ),
        sa.Column("annotation", sa.Text(), nullable=True),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'analyst_assessment'"),
            nullable=False,
        ),
        sa.Column(
            "is_archived",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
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
            "record_type IN ('intel_item', 'certin_advisory')",
            name="record_type_valid",
        ),
        sa.CheckConstraint(
            "(record_type = 'intel_item' AND certin_advisory_id IS NULL) OR "
            "(record_type = 'certin_advisory' AND intel_item_id IS NULL)",
            name="target_type_integrity",
        ),
        sa.CheckConstraint("btrim(title_snapshot) <> ''", name="title_snapshot_not_blank"),
        sa.CheckConstraint(
            "btrim(source_name_snapshot) <> ''",
            name="source_name_snapshot_not_blank",
        ),
        sa.CheckConstraint(
            "btrim(original_url_snapshot) <> ''",
            name="original_url_snapshot_not_blank",
        ),
        sa.CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        sa.CheckConstraint(
            "priority IN ('low', 'medium', 'high', 'critical')",
            name="priority_valid",
        ),
        sa.CheckConstraint("btrim(folder) <> ''", name="folder_not_blank"),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_intelligence_bookmarks_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_intelligence_bookmarks_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["intel_item_id"],
            ["intelligence_items.id"],
            name="fk_intelligence_bookmarks_intel_item_id_intelligence_items",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["certin_advisory_id"],
            ["certin_advisories.id"],
            name="fk_intelligence_bookmarks_certin_advisory_id_certin_advisories",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_intelligence_bookmarks"),
    )
    op.create_index(
        "uq_intel_bookmarks_org_item",
        "intelligence_bookmarks",
        ["organization_id", "intel_item_id"],
        unique=True,
        postgresql_where=sa.text("intel_item_id IS NOT NULL"),
    )
    op.create_index(
        "uq_intel_bookmarks_org_certin",
        "intelligence_bookmarks",
        ["organization_id", "certin_advisory_id"],
        unique=True,
        postgresql_where=sa.text("certin_advisory_id IS NOT NULL"),
    )
    op.create_index(
        "ix_intelligence_bookmarks_org_archived_created",
        "intelligence_bookmarks",
        ["organization_id", "is_archived", "created_at"],
    )
    op.create_index(
        "ix_intelligence_bookmarks_classification",
        "intelligence_bookmarks",
        ["classification"],
    )
    op.create_index(
        "ix_intelligence_bookmarks_priority",
        "intelligence_bookmarks",
        ["priority"],
    )
    op.create_index(
        "ix_intelligence_bookmarks_folder",
        "intelligence_bookmarks",
        ["folder"],
    )

    op.execute("ALTER TABLE intelligence_bookmarks ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE intelligence_bookmarks FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY intelligence_bookmarks_tenant_isolation ON intelligence_bookmarks "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute(
        "DROP POLICY IF EXISTS intelligence_bookmarks_tenant_isolation ON intelligence_bookmarks"
    )
    op.execute("ALTER TABLE intelligence_bookmarks NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE intelligence_bookmarks DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_intelligence_bookmarks_folder", table_name="intelligence_bookmarks")
    op.drop_index("ix_intelligence_bookmarks_priority", table_name="intelligence_bookmarks")
    op.drop_index("ix_intelligence_bookmarks_classification", table_name="intelligence_bookmarks")
    op.drop_index(
        "ix_intelligence_bookmarks_org_archived_created",
        table_name="intelligence_bookmarks",
    )
    op.drop_index("uq_intel_bookmarks_org_certin", table_name="intelligence_bookmarks")
    op.drop_index("uq_intel_bookmarks_org_item", table_name="intelligence_bookmarks")
    op.drop_table("intelligence_bookmarks")
