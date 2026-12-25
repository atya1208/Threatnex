"""m48 pir/rfi intelligence requirements tracker with org-private FORCE RLS

Revision ID: 20261225_0034
Revises: 20261219_0033
Create Date: 2026-12-25 01:20:00+05:30
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "20261225_0034"
down_revision = "20261219_0033"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "intel_requirements",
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
        sa.Column("requirement_code", sa.String(32), nullable=False),
        sa.Column("requirement_type", sa.String(16), nullable=False, server_default="pir"),
        sa.Column("title", sa.String(240), nullable=False),
        sa.Column("question", sa.Text(), nullable=False),
        sa.Column("priority", sa.String(16), nullable=False, server_default="high"),
        sa.Column("status", sa.String(24), nullable=False, server_default="open"),
        sa.Column("requester_name", sa.String(120), nullable=True),
        sa.Column("sector_focus", sa.String(120), nullable=True),
        sa.Column("answer_summary", sa.Text(), nullable=True),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("answered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "organization_id",
            "requirement_code",
            name="uq_intel_requirements_org_code",
        ),
        sa.CheckConstraint(
            "requirement_type IN ('pir', 'rfi')",
            name="ck_intel_requirements_type_valid",
        ),
        sa.CheckConstraint(
            "priority IN ('critical', 'high', 'medium', 'low')",
            name="ck_intel_requirements_priority_valid",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'answered', 'closed')",
            name="ck_intel_requirements_status_valid",
        ),
    )
    op.create_index(
        "ix_intel_requirements_organization_id", "intel_requirements", ["organization_id"]
    )
    op.create_index(
        "ix_intel_requirements_org_status",
        "intel_requirements",
        ["organization_id", "status"],
    )

    op.execute("ALTER TABLE intel_requirements ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE intel_requirements FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY intel_requirements_tenant_isolation
        ON intel_requirements
        USING (
            organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
        )
        WITH CHECK (
            organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
        );
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS intel_requirements_tenant_isolation ON intel_requirements;")
    op.drop_index("ix_intel_requirements_org_status", table_name="intel_requirements")
    op.drop_index("ix_intel_requirements_organization_id", table_name="intel_requirements")
    op.drop_table("intel_requirements")
