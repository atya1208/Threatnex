"""m49 investigation playbooks and playbook runs with org-private FORCE RLS

Revision ID: 20261225_0035
Revises: 20261225_0034
Create Date: 2026-12-25 01:30:00+05:30
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "20261225_0035"
down_revision = "20261225_0034"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "investigation_playbooks",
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
        sa.Column("playbook_code", sa.String(32), nullable=False),
        sa.Column("title", sa.String(240), nullable=False),
        sa.Column("artifact_type", sa.String(32), nullable=False),
        sa.Column("category", sa.String(32), nullable=False, server_default="artifact_workflow"),
        sa.Column("goal", sa.Text(), nullable=False),
        sa.Column(
            "steps",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("is_preset", sa.Boolean(), nullable=False, server_default=sa.text("false")),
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
            "playbook_code",
            name="uq_investigation_playbooks_org_code",
        ),
        sa.CheckConstraint(
            "category IN ('artifact_workflow', 'incident_triage', 'threat_hunting', 'reporting')",
            name="ck_investigation_playbooks_category_valid",
        ),
    )
    op.create_index(
        "ix_investigation_playbooks_organization_id",
        "investigation_playbooks",
        ["organization_id"],
    )
    op.create_index(
        "ix_investigation_playbooks_org_artifact",
        "investigation_playbooks",
        ["organization_id", "artifact_type"],
    )

    op.create_table(
        "playbook_runs",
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
            "playbook_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("investigation_playbooks.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("target_value", sa.String(255), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="in_progress"),
        sa.Column(
            "completed_steps",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column(
            "started_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.CheckConstraint(
            "status IN ('in_progress', 'completed', 'aborted')",
            name="ck_playbook_runs_status_valid",
        ),
    )
    op.create_index("ix_playbook_runs_organization_id", "playbook_runs", ["organization_id"])
    op.create_index("ix_playbook_runs_playbook_id", "playbook_runs", ["playbook_id"])

    for tbl in ("investigation_playbooks", "playbook_runs"):
        op.execute(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;")
        op.execute(
            f"""
            CREATE POLICY {tbl}_tenant_isolation
            ON {tbl}
            USING (
                organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
            )
            WITH CHECK (
                organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
            );
            """
        )


def downgrade() -> None:
    for tbl in ("playbook_runs", "investigation_playbooks"):
        op.execute(f"DROP POLICY IF EXISTS {tbl}_tenant_isolation ON {tbl};")
    op.drop_index("ix_playbook_runs_playbook_id", table_name="playbook_runs")
    op.drop_index("ix_playbook_runs_organization_id", table_name="playbook_runs")
    op.drop_table("playbook_runs")
    op.drop_index("ix_investigation_playbooks_org_artifact", table_name="investigation_playbooks")
    op.drop_index(
        "ix_investigation_playbooks_organization_id", table_name="investigation_playbooks"
    )
    op.drop_table("investigation_playbooks")
