"""m50 asset and crown-jewel watchlist with org-private FORCE RLS

Revision ID: 20261225_0036
Revises: 20261225_0035
Create Date: 2026-12-25 01:40:00+05:30
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "20261225_0036"
down_revision = "20261225_0035"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "org_assets",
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
        sa.Column("asset_code", sa.String(32), nullable=False),
        sa.Column("asset_type", sa.String(24), nullable=False),
        sa.Column("value", sa.String(255), nullable=False),
        sa.Column("normalized_value", sa.String(255), nullable=False),
        sa.Column("criticality", sa.String(24), nullable=False, server_default="high"),
        sa.Column("owner_team", sa.String(120), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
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
            "asset_type",
            "normalized_value",
            name="uq_org_assets_org_type_norm",
        ),
        sa.CheckConstraint(
            "asset_type IN ('domain', 'ip', 'cidr', 'asn', 'product_cpe', 'brand', 'email_domain')",
            name="ck_org_assets_type_valid",
        ),
        sa.CheckConstraint(
            "criticality IN ('crown_jewel', 'high', 'medium', 'low')",
            name="ck_org_assets_criticality_valid",
        ),
    )
    op.create_index("ix_org_assets_organization_id", "org_assets", ["organization_id"])
    op.create_index("ix_org_assets_org_type", "org_assets", ["organization_id", "asset_type"])

    op.execute("ALTER TABLE org_assets ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE org_assets FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY org_assets_tenant_isolation
        ON org_assets
        USING (
            organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
        )
        WITH CHECK (
            organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
        );
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS org_assets_tenant_isolation ON org_assets;")
    op.drop_index("ix_org_assets_org_type", table_name="org_assets")
    op.drop_index("ix_org_assets_organization_id", table_name="org_assets")
    op.drop_table("org_assets")
