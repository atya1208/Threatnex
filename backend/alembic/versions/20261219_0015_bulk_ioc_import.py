"""m20 org-private bulk IOC import batch and item tables with strict tenant RLS

Revision ID: 20261219_0015
Revises: 20261219_0014
Create Date: 2026-12-19 10:15:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0015"
down_revision: str | Sequence[str] | None = "20261219_0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "ioc_import_batches",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source_name", sa.String(length=160), nullable=False),
        sa.Column("source_reference_url", sa.Text(), nullable=True),
        sa.Column("input_format", sa.String(length=16), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=True),
        sa.Column(
            "on_duplicate",
            sa.String(length=24),
            server_default=sa.text("'skip'"),
            nullable=False,
        ),
        sa.Column(
            "default_severity",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column(
            "default_confidence",
            sa.Integer(),
            server_default=sa.text("50"),
            nullable=False,
        ),
        sa.Column(
            "default_classification",
            sa.String(length=24),
            server_default=sa.text("'tlp_amber'"),
            nullable=False,
        ),
        sa.Column(
            "default_epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
        sa.Column(
            "default_tags",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'pending'"),
            nullable=False,
        ),
        sa.Column("total_rows", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("created_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("merged_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("duplicate_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("invalid_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("failed_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("pending_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("duration_ms", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        sa.CheckConstraint("input_format IN ('txt', 'csv')", name="input_format_valid"),
        sa.CheckConstraint(
            "on_duplicate IN ('skip', 'merge_sighting')",
            name="on_duplicate_valid",
        ),
        sa.CheckConstraint(
            "default_severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="default_severity_valid",
        ),
        sa.CheckConstraint(
            "default_confidence >= 0 AND default_confidence <= 100",
            name="default_confidence_range",
        ),
        sa.CheckConstraint(
            "default_classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="default_classification_valid",
        ),
        sa.CheckConstraint(
            "default_epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="default_epistemic_label_valid",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'processing', 'completed', 'completed_with_errors', 'failed')",
            name="status_valid",
        ),
        sa.CheckConstraint("total_rows >= 0 AND total_rows <= 500", name="total_rows_range"),
        sa.CheckConstraint("created_count >= 0", name="created_count_non_negative"),
        sa.CheckConstraint("merged_count >= 0", name="merged_count_non_negative"),
        sa.CheckConstraint("duplicate_count >= 0", name="duplicate_count_non_negative"),
        sa.CheckConstraint("invalid_count >= 0", name="invalid_count_non_negative"),
        sa.CheckConstraint("failed_count >= 0", name="failed_count_non_negative"),
        sa.CheckConstraint("pending_count >= 0", name="pending_count_non_negative"),
        sa.CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_ioc_import_batches_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_ioc_import_batches_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ioc_import_batches"),
    )
    op.create_index(
        "ix_ioc_import_batches_org_created_at",
        "ioc_import_batches",
        ["organization_id", "created_at"],
    )
    op.create_index("ix_ioc_import_batches_status", "ioc_import_batches", ["status"])
    op.execute("ALTER TABLE ioc_import_batches ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_import_batches FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY ioc_import_batches_tenant_isolation ON ioc_import_batches "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )

    op.create_table(
        "ioc_import_items",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("batch_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("row_number", sa.Integer(), nullable=False),
        sa.Column("raw_value", sa.Text(), nullable=False),
        sa.Column("detected_ioc_type", sa.String(length=16), nullable=True),
        sa.Column("normalized_value", sa.Text(), nullable=True),
        sa.Column("defanged_value", sa.Text(), nullable=True),
        sa.Column("item_status", sa.String(length=24), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("ioc_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("row_number >= 1", name="row_number_positive"),
        sa.CheckConstraint(
            "item_status IN ('pending', 'created', 'merged', 'duplicate', 'invalid', 'failed')",
            name="item_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_ioc_import_items_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["batch_id"],
            ["ioc_import_batches.id"],
            name="fk_ioc_import_items_batch_id_ioc_import_batches",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"],
            ["iocs.id"],
            name="fk_ioc_import_items_ioc_id_iocs",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ioc_import_items"),
    )
    op.create_index(
        "ix_ioc_import_items_batch_row",
        "ioc_import_items",
        ["batch_id", "row_number"],
    )
    op.create_index(
        "ix_ioc_import_items_batch_status",
        "ioc_import_items",
        ["batch_id", "item_status"],
    )
    op.create_index(
        "ix_ioc_import_items_org_created_at",
        "ioc_import_items",
        ["organization_id", "created_at"],
    )
    op.execute("ALTER TABLE ioc_import_items ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_import_items FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY ioc_import_items_tenant_isolation ON ioc_import_items "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS ioc_import_items_tenant_isolation ON ioc_import_items")
    op.execute("ALTER TABLE ioc_import_items NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_import_items DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_ioc_import_items_org_created_at", table_name="ioc_import_items")
    op.drop_index("ix_ioc_import_items_batch_status", table_name="ioc_import_items")
    op.drop_index("ix_ioc_import_items_batch_row", table_name="ioc_import_items")
    op.drop_table("ioc_import_items")

    op.execute("DROP POLICY IF EXISTS ioc_import_batches_tenant_isolation ON ioc_import_batches")
    op.execute("ALTER TABLE ioc_import_batches NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_import_batches DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_ioc_import_batches_status", table_name="ioc_import_batches")
    op.drop_index("ix_ioc_import_batches_org_created_at", table_name="ioc_import_batches")
    op.drop_table("ioc_import_batches")
