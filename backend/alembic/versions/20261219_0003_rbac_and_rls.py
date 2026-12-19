"""m04 rbac roles, audit_logs, and fail-closed postgresql rls

Revision ID: 20261219_0003
Revises: 20261219_0002
Create Date: 2026-12-19 06:20:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0003"
down_revision: str | Sequence[str] | None = "20261219_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_TENANT_EXPR = (
    "organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
)
_AUTH_LOOKUP_EXPR = "current_setting('app.auth_lookup_mode', true) = '1'"


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column(
            "role",
            sa.String(length=20),
            server_default=sa.text("'viewer'"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        "role_valid",
        "users",
        "role IN ('admin', 'analyst', 'viewer')",
    )
    op.create_index(
        "ix_users_org_role_active",
        "users",
        ["organization_id", "role", "is_active"],
        unique=False,
    )

    op.create_table(
        "audit_logs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(length=80), nullable=False),
        sa.Column("target_type", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=128), nullable=True),
        sa.Column(
            "details",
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
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_audit_logs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name="fk_audit_logs_actor_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
    )
    op.create_index(
        "ix_audit_logs_organization_id", "audit_logs", ["organization_id"], unique=False
    )
    op.create_index("ix_audit_logs_actor_user_id", "audit_logs", ["actor_user_id"], unique=False)
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"], unique=False)
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"], unique=False)

    # Enable & FORCE fail-closed PostgreSQL Row-Level Security.
    # No missing-context bypass: NULL/empty app.current_org_id yields 0 rows for ALL mutations.
    for table_name in ("users", "user_sessions", "audit_logs"):
        op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table_name}_tenant_isolation ON {table_name} "
            f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
        )

    # Narrow READ-ONLY (FOR SELECT) policies for pre-tenant auth/session resolution.
    op.execute(
        f"CREATE POLICY users_select_auth_lookup ON users FOR SELECT USING ({_AUTH_LOOKUP_EXPR})"
    )
    op.execute(
        f"CREATE POLICY user_sessions_select_auth_lookup ON user_sessions "
        f"FOR SELECT USING ({_AUTH_LOOKUP_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS user_sessions_select_auth_lookup ON user_sessions")
    op.execute("DROP POLICY IF EXISTS users_select_auth_lookup ON users")

    for table_name in ("audit_logs", "user_sessions", "users"):
        op.execute(f"DROP POLICY IF EXISTS {table_name}_tenant_isolation ON {table_name}")
        op.execute(f"ALTER TABLE {table_name} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table_name} DISABLE ROW LEVEL SECURITY")

    op.drop_index("ix_audit_logs_created_at", table_name="audit_logs")
    op.drop_index("ix_audit_logs_action", table_name="audit_logs")
    op.drop_index("ix_audit_logs_actor_user_id", table_name="audit_logs")
    op.drop_index("ix_audit_logs_organization_id", table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_index("ix_users_org_role_active", table_name="users")
    op.drop_constraint("role_valid", "users", type_="check")
    op.drop_column("users", "role")
