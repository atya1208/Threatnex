"""m19 org-private iocs table with strict tenant RLS

Revision ID: 20261219_0014
Revises: 20261219_0013
Create Date: 2026-12-19 10:10:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0014"
down_revision: str | Sequence[str] | None = "20261219_0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "iocs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("ioc_type", sa.String(length=16), nullable=False),
        sa.Column("raw_value", sa.Text(), nullable=False),
        sa.Column("normalized_value", sa.Text(), nullable=False),
        sa.Column("defanged_value", sa.Text(), nullable=False),
        sa.Column("source_name", sa.String(length=160), nullable=False),
        sa.Column("source_reference_url", sa.Text(), nullable=True),
        sa.Column("intelligence_item_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("certin_advisory_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'new'"),
            nullable=False,
        ),
        sa.Column(
            "severity",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column(
            "confidence",
            sa.Integer(),
            server_default=sa.text("50"),
            nullable=False,
        ),
        sa.Column(
            "classification",
            sa.String(length=24),
            server_default=sa.text("'tlp_amber'"),
            nullable=False,
        ),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
        sa.Column(
            "tags",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "sighting_count",
            sa.Integer(),
            server_default=sa.text("1"),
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
            "ioc_type IN ('ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email')",
            name="ioc_type_valid",
        ),
        sa.CheckConstraint("btrim(raw_value) <> ''", name="raw_value_not_blank"),
        sa.CheckConstraint("btrim(normalized_value) <> ''", name="normalized_value_not_blank"),
        sa.CheckConstraint("btrim(defanged_value) <> ''", name="defanged_value_not_blank"),
        sa.CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        sa.CheckConstraint(
            "status IN ('new', 'active', 'monitoring', 'benign', "
            "'false_positive', 'expired', 'archived')",
            name="status_valid",
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="severity_valid",
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.CheckConstraint("sighting_count >= 1", name="sighting_count_positive"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_iocs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_iocs_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["intelligence_item_id"],
            ["intelligence_items.id"],
            name="fk_iocs_intelligence_item_id_intelligence_items",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["certin_advisory_id"],
            ["certin_advisories.id"],
            name="fk_iocs_certin_advisory_id_certin_advisories",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_iocs"),
    )
    op.create_index(
        "uq_iocs_org_type_normalized",
        "iocs",
        ["organization_id", "ioc_type", "normalized_value"],
        unique=True,
    )
    op.create_index("ix_iocs_org_created_at", "iocs", ["organization_id", "created_at"])
    op.create_index("ix_iocs_ioc_type", "iocs", ["ioc_type"])
    op.create_index("ix_iocs_status", "iocs", ["status"])
    op.create_index("ix_iocs_severity", "iocs", ["severity"])
    op.create_index("ix_iocs_normalized_value", "iocs", ["normalized_value"])

    op.execute("ALTER TABLE iocs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE iocs FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY iocs_tenant_isolation ON iocs "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS iocs_tenant_isolation ON iocs")
    op.execute("ALTER TABLE iocs NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE iocs DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_iocs_normalized_value", table_name="iocs")
    op.drop_index("ix_iocs_severity", table_name="iocs")
    op.drop_index("ix_iocs_status", table_name="iocs")
    op.drop_index("ix_iocs_ioc_type", table_name="iocs")
    op.drop_index("ix_iocs_org_created_at", table_name="iocs")
    op.drop_index("uq_iocs_org_type_normalized", table_name="iocs")
    op.drop_table("iocs")
