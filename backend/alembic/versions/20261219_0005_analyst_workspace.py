"""m07 analyst workspace tasks and notes with fail-closed postgresql rls

Revision ID: 20261219_0005
Revises: 20261219_0004
Create Date: 2026-12-19 06:35:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0005"
down_revision: str | Sequence[str] | None = "20261219_0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = (
    "organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
)


def upgrade() -> None:
    op.create_table(
        "analyst_tasks",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "status",
            sa.String(length=20),
            server_default=sa.text("'todo'"),
            nullable=False,
        ),
        sa.Column(
            "priority",
            sa.String(length=16),
            server_default=sa.text("'medium'"),
            nullable=False,
        ),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint(
            "status IN ('todo', 'in_progress', 'blocked', 'done')",
            name="status_valid",
        ),
        sa.CheckConstraint(
            "priority IN ('low', 'medium', 'high', 'critical')",
            name="priority_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_analyst_tasks_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_analyst_tasks_owner_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_analyst_tasks"),
    )
    op.create_index(
        "ix_analyst_tasks_organization_id",
        "analyst_tasks",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_analyst_tasks_owner_user_id",
        "analyst_tasks",
        ["owner_user_id"],
        unique=False,
    )
    op.create_index(
        "ix_analyst_tasks_org_status_priority",
        "analyst_tasks",
        ["organization_id", "status", "priority"],
        unique=False,
    )

    op.create_table(
        "analyst_notes",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("author_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("task_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'observed_fact'"),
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
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint("btrim(content) <> ''", name="content_not_blank"),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_analyst_notes_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["author_user_id"],
            ["users.id"],
            name="fk_analyst_notes_author_user_id_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["analyst_tasks.id"],
            name="fk_analyst_notes_task_id_analyst_tasks",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_analyst_notes"),
    )
    op.create_index(
        "ix_analyst_notes_organization_id",
        "analyst_notes",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_analyst_notes_author_user_id",
        "analyst_notes",
        ["author_user_id"],
        unique=False,
    )
    op.create_index(
        "ix_analyst_notes_task_id",
        "analyst_notes",
        ["task_id"],
        unique=False,
    )
    op.create_index(
        "ix_analyst_notes_epistemic_label",
        "analyst_notes",
        ["epistemic_label"],
        unique=False,
    )

    op.execute("ALTER TABLE analyst_tasks ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE analyst_tasks FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY analyst_tasks_tenant_isolation ON analyst_tasks "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )

    op.execute("ALTER TABLE analyst_notes ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE analyst_notes FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY analyst_notes_tenant_isolation ON analyst_notes "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS analyst_notes_tenant_isolation ON analyst_notes")
    op.execute("ALTER TABLE analyst_notes NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE analyst_notes DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_analyst_notes_epistemic_label", table_name="analyst_notes")
    op.drop_index("ix_analyst_notes_task_id", table_name="analyst_notes")
    op.drop_index("ix_analyst_notes_author_user_id", table_name="analyst_notes")
    op.drop_index("ix_analyst_notes_organization_id", table_name="analyst_notes")
    op.drop_table("analyst_notes")

    op.execute("DROP POLICY IF EXISTS analyst_tasks_tenant_isolation ON analyst_tasks")
    op.execute("ALTER TABLE analyst_tasks NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE analyst_tasks DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_analyst_tasks_org_status_priority", table_name="analyst_tasks")
    op.drop_index("ix_analyst_tasks_owner_user_id", table_name="analyst_tasks")
    op.drop_index("ix_analyst_tasks_organization_id", table_name="analyst_tasks")
    op.drop_table("analyst_tasks")
