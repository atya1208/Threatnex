"""m13 cert-in advisory center schema with hybrid shared/org-scoped rls

Revision ID: 20261219_0008
Revises: 20261219_0007
Create Date: 2026-12-19 06:55:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0008"
down_revision: str | Sequence[str] | None = "20261219_0007"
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
        "certin_advisories",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("intelligence_item_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("advisory_id", sa.String(length=64), nullable=False),
        sa.Column("advisory_type", sa.String(length=32), nullable=False),
        sa.Column(
            "severity",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column(
            "affected_software",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "cve_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("original_url", sa.String(length=2048), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "collected_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
        sa.Column(
            "triage_status",
            sa.String(length=24),
            server_default=sa.text("'new'"),
            nullable=False,
        ),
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
        sa.CheckConstraint("btrim(advisory_id) <> ''", name="advisory_id_not_blank"),
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint("btrim(original_url) <> ''", name="original_url_not_blank"),
        sa.CheckConstraint(
            "advisory_type IN ('vulnerability_note', 'security_advisory', 'alert', 'guideline')",
            name="advisory_type_valid",
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="severity_valid",
        ),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.CheckConstraint(
            "triage_status IN ('new', 'reviewing', 'actionable', 'mitigated', 'archived')",
            name="triage_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_certin_advisories_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["intelligence_sources.id"],
            name="fk_certin_advisories_source_id_intelligence_sources",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["intelligence_item_id"],
            ["intelligence_items.id"],
            name="fk_certin_advisories_intelligence_item_id_intelligence_items",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_certin_advisories_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_certin_advisories"),
    )

    op.create_index("ix_certin_advisories_severity", "certin_advisories", ["severity"])
    op.create_index("ix_certin_advisories_advisory_type", "certin_advisories", ["advisory_type"])
    op.create_index("ix_certin_advisories_triage_status", "certin_advisories", ["triage_status"])
    op.create_index("ix_certin_advisories_published_at", "certin_advisories", ["published_at"])
    op.create_index(
        "ix_certin_advisories_organization_id",
        "certin_advisories",
        ["organization_id"],
    )
    op.create_index(
        "uq_certin_advisories_shared_id",
        "certin_advisories",
        [sa.text("upper(advisory_id)")],
        unique=True,
        postgresql_where=sa.text("organization_id IS NULL"),
    )
    op.create_index(
        "uq_certin_advisories_org_id",
        "certin_advisories",
        ["organization_id", sa.text("upper(advisory_id)")],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )

    op.execute("ALTER TABLE certin_advisories ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE certin_advisories FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY certin_advisories_read ON certin_advisories FOR SELECT USING ({_READ_EXPR})"
    )
    op.execute(
        "CREATE POLICY certin_advisories_insert ON certin_advisories "
        f"FOR INSERT WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        "CREATE POLICY certin_advisories_update ON certin_advisories "
        f"FOR UPDATE USING ({_WRITE_EXPR}) WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        "CREATE POLICY certin_advisories_delete ON certin_advisories "
        f"FOR DELETE USING ({_WRITE_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS certin_advisories_delete ON certin_advisories")
    op.execute("DROP POLICY IF EXISTS certin_advisories_update ON certin_advisories")
    op.execute("DROP POLICY IF EXISTS certin_advisories_insert ON certin_advisories")
    op.execute("DROP POLICY IF EXISTS certin_advisories_read ON certin_advisories")
    op.execute("ALTER TABLE certin_advisories NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE certin_advisories DISABLE ROW LEVEL SECURITY")
    op.drop_index("uq_certin_advisories_org_id", table_name="certin_advisories")
    op.drop_index("uq_certin_advisories_shared_id", table_name="certin_advisories")
    op.drop_index("ix_certin_advisories_organization_id", table_name="certin_advisories")
    op.drop_index("ix_certin_advisories_published_at", table_name="certin_advisories")
    op.drop_index("ix_certin_advisories_triage_status", table_name="certin_advisories")
    op.drop_index("ix_certin_advisories_advisory_type", table_name="certin_advisories")
    op.drop_index("ix_certin_advisories_severity", table_name="certin_advisories")
    op.drop_table("certin_advisories")
