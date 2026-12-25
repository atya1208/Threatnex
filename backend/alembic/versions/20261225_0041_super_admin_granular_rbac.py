"""Section 17 — Super Admin, configurable roles, overrides, teams & record shares.

Revision ID: 20261225_0041
Revises: 20261225_0040
Additive migration preserving legacy users.role checks and ROLE_PERMISSIONS fallback.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261225_0041"
down_revision: str | Sequence[str] | None = "20261225_0040"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def _enable_force_rls(table_name: str) -> None:
    op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY {table_name}_tenant_isolation ON {table_name} FOR ALL "
        f"USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def upgrade() -> None:
    # 1. custom_roles
    op.create_table(
        "custom_roles",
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
        sa.Column("role_key", sa.String(64), nullable=False),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("rank", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.Column(
            "is_system_starter",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint("organization_id", "role_key", name="uq_custom_roles_org_key"),
    )
    _enable_force_rls("custom_roles")

    # 2. role_permissions
    op.create_table(
        "role_permissions",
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
        sa.Column(
            "custom_role_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("custom_roles.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("module_key", sa.String(32), nullable=False),
        sa.Column("action_key", sa.String(32), nullable=False),
        sa.Column("allowed", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.UniqueConstraint(
            "custom_role_id",
            "module_key",
            "action_key",
            name="uq_role_permissions_role_mod_act",
        ),
    )
    _enable_force_rls("role_permissions")

    # 3. user_permission_overrides
    op.create_table(
        "user_permission_overrides",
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
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("module_key", sa.String(32), nullable=False),
        sa.Column("action_key", sa.String(32), nullable=False),
        sa.Column("effect", sa.String(16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column(
            "granted_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint("effect IN ('grant', 'revoke')", name="ck_user_perm_effect"),
        sa.UniqueConstraint(
            "organization_id",
            "user_id",
            "module_key",
            "action_key",
            name="uq_user_perm_overrides_org_user_mod_act",
        ),
    )
    _enable_force_rls("user_permission_overrides")

    # 4. teams
    op.create_table(
        "teams",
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
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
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
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint("organization_id", "name", name="uq_teams_org_name"),
    )
    _enable_force_rls("teams")

    # 5. team_members
    op.create_table(
        "team_members",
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
        sa.Column(
            "team_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("teams.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "team_role",
            sa.String(16),
            nullable=False,
            server_default=sa.text("'member'"),
        ),
        sa.CheckConstraint("team_role IN ('lead', 'member')", name="ck_team_members_role"),
        sa.UniqueConstraint("team_id", "user_id", name="uq_team_members_team_user"),
    )
    _enable_force_rls("team_members")

    # 6. record_shares
    op.create_table(
        "record_shares",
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
        sa.Column("entity_type", sa.String(24), nullable=False),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "shared_with_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column(
            "shared_with_team_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("teams.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column(
            "access_level",
            sa.String(16),
            nullable=False,
            server_default=sa.text("'view'"),
        ),
        sa.Column(
            "granted_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "entity_type IN ('hunt_case', 'threat_report')",
            name="ck_record_shares_entity_type",
        ),
        sa.CheckConstraint(
            "access_level IN ('view', 'edit')",
            name="ck_record_shares_access_level",
        ),
    )
    _enable_force_rls("record_shares")

    # 7. Additive columns on users
    op.add_column(
        "users",
        sa.Column(
            "is_super_admin",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "users",
        sa.Column(
            "custom_role_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("custom_roles.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index(
        "uq_users_single_super_admin",
        "users",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("is_super_admin = true"),
    )

    # 8. Additive visibility column on hunt_cases and threat_reports
    for tbl in ("hunt_cases", "threat_reports"):
        op.add_column(
            tbl,
            sa.Column(
                "visibility",
                sa.String(20),
                nullable=False,
                server_default=sa.text("'org_wide'"),
            ),
        )
        op.create_check_constraint(
            f"ck_{tbl}_visibility",
            tbl,
            "visibility IN ('private', 'shared_users', 'shared_team', 'org_wide')",
        )


def downgrade() -> None:
    for tbl in ("threat_reports", "hunt_cases"):
        op.drop_constraint(f"ck_{tbl}_visibility", tbl, type_="check")
        op.drop_column(tbl, "visibility")

    op.drop_index("uq_users_single_super_admin", table_name="users")
    op.drop_column("users", "custom_role_id")
    op.drop_column("users", "is_super_admin")

    for tbl in (
        "record_shares",
        "team_members",
        "teams",
        "user_permission_overrides",
        "role_permissions",
        "custom_roles",
    ):
        op.execute(f"DROP POLICY IF EXISTS {tbl}_tenant_isolation ON {tbl}")
        op.drop_table(tbl)
