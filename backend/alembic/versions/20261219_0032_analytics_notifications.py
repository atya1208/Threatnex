"""m42 m43 advanced analytics and notification engine with org-private FORCE RLS

Revision ID: 20261219_0032
Revises: 20261219_0031
Create Date: 2026-12-19 19:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0032"
down_revision: str | Sequence[str] | None = "20261219_0031"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def _enable_tenant_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY {table}_tenant_isolation ON {table} "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def _disable_tenant_rls(table: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table}")
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def upgrade() -> None:
    # 1. notification_rules (strictly org-private FORCE RLS)
    op.create_table(
        "notification_rules",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("event_type", sa.String(length=48), nullable=False),
        sa.Column(
            "min_severity",
            sa.String(length=16),
            server_default=sa.text("'high'"),
            nullable=False,
        ),
        sa.Column(
            "channel",
            sa.String(length=24),
            server_default=sa.text("'in_app'"),
            nullable=False,
        ),
        sa.Column("webhook_url", sa.Text(), nullable=True),
        sa.Column("secret_env_var_name", sa.String(length=128), nullable=True),
        sa.Column(
            "is_enabled",
            sa.Boolean(),
            server_default=sa.text("true"),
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
        sa.CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        sa.CheckConstraint(
            "event_type IN ('critical_certin', 'kev_vuln', 'high_risk_ioc', "
            "'failing_source', 'ai_draft_pending', 'stix_poll_error', 'correlation_confirmed')",
            name="event_type_valid",
        ),
        sa.CheckConstraint(
            "min_severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="min_severity_valid",
        ),
        sa.CheckConstraint("channel IN ('in_app', 'webhook_env')", name="channel_valid"),
        sa.CheckConstraint(
            "secret_env_var_name IS NULL OR secret_env_var_name ~ '^[A-Z][A-Z0-9_]{2,63}$'",
            name="env_var_format",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_notification_rules_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_notification_rules_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_notification_rules"),
    )
    op.create_index(
        "uq_notif_rules_org_name",
        "notification_rules",
        ["organization_id", "name"],
        unique=True,
    )
    op.create_index(
        "ix_notif_rules_org_enabled_event",
        "notification_rules",
        ["organization_id", "is_enabled", "event_type"],
    )
    _enable_tenant_rls("notification_rules")

    # 2. notifications (strictly org-private FORCE RLS)
    op.create_table(
        "notifications",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("rule_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(length=48), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("entity_type", sa.String(length=48), nullable=True),
        sa.Column("entity_id", sa.String(length=64), nullable=True),
        sa.Column(
            "delivery_status",
            sa.String(length=24),
            server_default=sa.text("'in_app_unread'"),
            nullable=False,
        ),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("read_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint("btrim(message) <> ''", name="message_not_blank"),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="severity_valid",
        ),
        sa.CheckConstraint(
            "delivery_status IN ('in_app_unread', 'in_app_read', 'webhook_sent', 'webhook_failed')",
            name="delivery_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_notifications_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["rule_id"],
            ["notification_rules.id"],
            name="fk_notifications_rule_id_notification_rules",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["read_by_user_id"],
            ["users.id"],
            name="fk_notifications_read_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_notifications"),
    )
    op.create_index(
        "ix_notif_org_status_created",
        "notifications",
        ["organization_id", "delivery_status", "created_at"],
    )
    op.create_index(
        "ix_notif_org_created",
        "notifications",
        ["organization_id", "created_at"],
    )
    _enable_tenant_rls("notifications")


def downgrade() -> None:
    _disable_tenant_rls("notifications")
    op.drop_index("ix_notif_org_created", table_name="notifications")
    op.drop_index("ix_notif_org_status_created", table_name="notifications")
    op.drop_table("notifications")

    _disable_tenant_rls("notification_rules")
    op.drop_index("ix_notif_rules_org_enabled_event", table_name="notification_rules")
    op.drop_index("uq_notif_rules_org_name", table_name="notification_rules")
    op.drop_table("notification_rules")
