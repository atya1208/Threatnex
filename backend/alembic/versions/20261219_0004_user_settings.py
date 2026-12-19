"""m10 user settings schema with fail-closed postgresql rls

Revision ID: 20261219_0004
Revises: 20261219_0003
Create Date: 2026-12-19 06:30:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0004"
down_revision: str | Sequence[str] | None = "20261219_0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = (
    "organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
)


def upgrade() -> None:
    op.create_table(
        "user_settings",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "theme",
            sa.String(length=10),
            server_default=sa.text("'dark'"),
            nullable=False,
        ),
        sa.Column(
            "timezone",
            sa.String(length=64),
            server_default=sa.text("'UTC'"),
            nullable=False,
        ),
        sa.Column(
            "density",
            sa.String(length=16),
            server_default=sa.text("'default'"),
            nullable=False,
        ),
        sa.Column(
            "auto_defang_iocs",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "ai_assistant_enabled",
            sa.Boolean(),
            server_default=sa.text("false"),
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
        sa.CheckConstraint("theme IN ('dark', 'light')", name="theme_valid"),
        sa.CheckConstraint("density IN ('default', 'compact')", name="density_valid"),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_user_settings_user_id_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_user_settings_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_user_settings"),
        sa.UniqueConstraint("user_id", name="uq_user_settings_user_id"),
    )
    op.create_index(
        "ix_user_settings_organization_id",
        "user_settings",
        ["organization_id"],
        unique=False,
    )

    op.execute("ALTER TABLE user_settings ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE user_settings FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY user_settings_tenant_isolation ON user_settings "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS user_settings_tenant_isolation ON user_settings")
    op.execute("ALTER TABLE user_settings NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE user_settings DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_user_settings_organization_id", table_name="user_settings")
    op.drop_table("user_settings")
