"""m16 content processing metadata on intelligence_items and content_processing_runs

Revision ID: 20261219_0011
Revises: 20261219_0010
Create Date: 2026-12-19 07:20:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0011"
down_revision: str | Sequence[str] | None = "20261219_0010"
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
    op.add_column("intelligence_items", sa.Column("normalized_title", sa.Text(), nullable=True))
    op.add_column("intelligence_items", sa.Column("cleaned_text", sa.Text(), nullable=True))
    op.add_column(
        "intelligence_items",
        sa.Column("normalized_fingerprint", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "intelligence_items",
        sa.Column(
            "extracted_iocs",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text(
                '\'{"ipv4":[],"domains":[],"urls":[],"hashes":[],"emails":[]}\'::jsonb'
            ),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_items",
        sa.Column(
            "mitre_techniques",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_items",
        sa.Column(
            "word_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_items",
        sa.Column(
            "processing_status",
            sa.String(length=16),
            server_default=sa.text("'pending'"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_items",
        sa.Column("processor_version", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "intelligence_items",
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_check_constraint(
        "word_count_non_negative",
        "intelligence_items",
        "word_count >= 0",
    )
    op.create_check_constraint(
        "processing_status_valid",
        "intelligence_items",
        "processing_status IN ('pending', 'processed', 'failed')",
    )
    op.create_check_constraint(
        "normalized_fingerprint_hex",
        "intelligence_items",
        "normalized_fingerprint IS NULL OR normalized_fingerprint ~ '^[0-9a-f]{64}$'",
    )

    op.create_index(
        "ix_intelligence_items_processing_status",
        "intelligence_items",
        ["processing_status"],
    )
    op.create_index(
        "ix_intelligence_items_normalized_fingerprint",
        "intelligence_items",
        ["normalized_fingerprint"],
    )

    op.create_table(
        "content_processing_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("triggered_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("mode", sa.String(length=24), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("items_scanned", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("items_processed", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("items_failed", sa.Integer(), server_default=sa.text("0"), nullable=False),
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
            "mode IN ('pending', 'reprocess_all', 'single_item')",
            name="mode_valid",
        ),
        sa.CheckConstraint(
            "status IN ('ok', 'partial', 'error')",
            name="status_valid",
        ),
        sa.CheckConstraint("items_scanned >= 0", name="items_scanned_non_negative"),
        sa.CheckConstraint("items_processed >= 0", name="items_processed_non_negative"),
        sa.CheckConstraint("items_failed >= 0", name="items_failed_non_negative"),
        sa.CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_content_processing_runs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["triggered_by_user_id"],
            ["users.id"],
            name="fk_content_processing_runs_triggered_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_content_processing_runs"),
    )
    op.create_index(
        "ix_content_processing_runs_started_at",
        "content_processing_runs",
        ["started_at"],
    )
    op.create_index(
        "ix_content_processing_runs_organization_id",
        "content_processing_runs",
        ["organization_id"],
    )

    op.execute("ALTER TABLE content_processing_runs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE content_processing_runs FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY content_processing_runs_read ON content_processing_runs "
        f"FOR SELECT USING ({_READ_EXPR})"
    )
    op.execute(
        f"CREATE POLICY content_processing_runs_insert ON content_processing_runs "
        f"FOR INSERT WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        f"CREATE POLICY content_processing_runs_update ON content_processing_runs "
        f"FOR UPDATE USING ({_WRITE_EXPR}) WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        f"CREATE POLICY content_processing_runs_delete ON content_processing_runs "
        f"FOR DELETE USING ({_WRITE_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS content_processing_runs_delete ON content_processing_runs")
    op.execute("DROP POLICY IF EXISTS content_processing_runs_update ON content_processing_runs")
    op.execute("DROP POLICY IF EXISTS content_processing_runs_insert ON content_processing_runs")
    op.execute("DROP POLICY IF EXISTS content_processing_runs_read ON content_processing_runs")
    op.execute("ALTER TABLE content_processing_runs NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE content_processing_runs DISABLE ROW LEVEL SECURITY")
    op.drop_index(
        "ix_content_processing_runs_organization_id",
        table_name="content_processing_runs",
    )
    op.drop_index(
        "ix_content_processing_runs_started_at",
        table_name="content_processing_runs",
    )
    op.drop_table("content_processing_runs")

    op.drop_index(
        "ix_intelligence_items_normalized_fingerprint",
        table_name="intelligence_items",
    )
    op.drop_index(
        "ix_intelligence_items_processing_status",
        table_name="intelligence_items",
    )
    op.drop_constraint(
        "normalized_fingerprint_hex",
        "intelligence_items",
        type_="check",
    )
    op.drop_constraint(
        "processing_status_valid",
        "intelligence_items",
        type_="check",
    )
    op.drop_constraint(
        "word_count_non_negative",
        "intelligence_items",
        type_="check",
    )

    op.drop_column("intelligence_items", "processed_at")
    op.drop_column("intelligence_items", "processor_version")
    op.drop_column("intelligence_items", "processing_status")
    op.drop_column("intelligence_items", "word_count")
    op.drop_column("intelligence_items", "mitre_techniques")
    op.drop_column("intelligence_items", "extracted_iocs")
    op.drop_column("intelligence_items", "normalized_fingerprint")
    op.drop_column("intelligence_items", "cleaned_text")
    op.drop_column("intelligence_items", "normalized_title")
