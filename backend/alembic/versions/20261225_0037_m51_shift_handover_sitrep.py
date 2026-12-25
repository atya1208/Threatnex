"""m51 shift handover and executive sitrep log with org-private FORCE RLS

Revision ID: 20261225_0037
Revises: 20261225_0036
Create Date: 2026-12-25 01:45:00+05:30
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "20261225_0037"
down_revision = "20261225_0036"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "shift_handovers",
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
        sa.Column("handover_code", sa.String(32), nullable=False),
        sa.Column("report_period", sa.String(16), nullable=False, server_default="shift"),
        sa.Column("shift_label", sa.String(120), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column(
            "top_themes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "top_cves",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "top_malware",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "top_actors",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "open_actions",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "recommended_focus",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "metrics_snapshot",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("status", sa.String(24), nullable=False, server_default="draft"),
        sa.Column(
            "created_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "signed_off_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("signed_off_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.UniqueConstraint("organization_id", "handover_code", name="uq_shift_handovers_org_code"),
        sa.CheckConstraint(
            "report_period IN ('shift', 'daily', 'weekly')", name="ck_shift_handovers_period_valid"
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'signed_off')", name="ck_shift_handovers_status_valid"
        ),
    )
    op.create_index("ix_shift_handovers_organization_id", "shift_handovers", ["organization_id"])
    op.create_index(
        "ix_shift_handovers_org_status", "shift_handovers", ["organization_id", "status"]
    )
    op.execute("ALTER TABLE shift_handovers ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE shift_handovers FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY shift_handovers_tenant_isolation ON shift_handovers
        USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
        WITH CHECK (
                organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
            );
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS shift_handovers_tenant_isolation ON shift_handovers;")
    op.drop_index("ix_shift_handovers_org_status", table_name="shift_handovers")
    op.drop_index("ix_shift_handovers_organization_id", table_name="shift_handovers")
    op.drop_table("shift_handovers")
