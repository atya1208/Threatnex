"""p3.5 hunting room v2: hunt queue, internal searches, case decisions with FORCE RLS

Revision ID: 20261225_0038
Revises: 20261225_0037
Create Date: 2026-12-25 01:50:00+05:30
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "20261225_0038"
down_revision = "20261225_0037"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "hunt_queue_items",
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
        sa.Column("queue_code", sa.String(32), nullable=False),
        sa.Column("title", sa.String(240), nullable=False),
        sa.Column("artifact_type", sa.String(32), nullable=False),
        sa.Column("artifact_value", sa.String(255), nullable=False),
        sa.Column("source_ref", sa.String(160), nullable=True),
        sa.Column("priority", sa.String(16), nullable=False, server_default="high"),
        sa.Column("status", sa.String(24), nullable=False, server_default="queued"),
        sa.Column("hypothesis", sa.Text(), nullable=True),
        sa.Column(
            "promoted_case_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("hunt_cases.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "assigned_to_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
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
        sa.UniqueConstraint("organization_id", "queue_code", name="uq_hunt_queue_items_org_code"),
        sa.CheckConstraint(
            "priority IN ('critical', 'high', 'medium', 'low')", name="ck_hunt_queue_priority_valid"
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'claimed', 'promoted', 'dismissed')",
            name="ck_hunt_queue_status_valid",
        ),
    )
    op.create_index("ix_hunt_queue_items_organization_id", "hunt_queue_items", ["organization_id"])
    op.create_index(
        "ix_hunt_queue_items_org_status", "hunt_queue_items", ["organization_id", "status"]
    )

    op.create_table(
        "hunt_internal_searches",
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
            "hunt_case_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("hunt_cases.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("platform", sa.String(32), nullable=False),
        sa.Column("query_text", sa.Text(), nullable=False),
        sa.Column("time_window", sa.String(64), nullable=True),
        sa.Column("hit_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("finding_summary", sa.Text(), nullable=True),
        sa.Column(
            "executed_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "executed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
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
        sa.CheckConstraint(
            "platform IN ('siem', 'edr', 'proxy', 'firewall', 'dns', 'email', 'ndr', 'other')",
            name="ck_hunt_internal_searches_platform",
        ),
        sa.CheckConstraint("hit_count >= 0", name="ck_hunt_internal_searches_hits_nonneg"),
    )
    op.create_index(
        "ix_hunt_internal_searches_organization_id", "hunt_internal_searches", ["organization_id"]
    )
    op.create_index("ix_hunt_internal_searches_case_id", "hunt_internal_searches", ["hunt_case_id"])

    op.create_table(
        "hunt_case_decisions",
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
            "hunt_case_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("hunt_cases.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("verdict", sa.String(24), nullable=False),
        sa.Column("confidence", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "recommended_actions",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("escalated_to_ir", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "decided_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "decided_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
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
        sa.UniqueConstraint("hunt_case_id", name="uq_hunt_case_decisions_case_id"),
        sa.CheckConstraint(
            "verdict IN ('malicious', 'suspicious', 'benign', 'inconclusive')",
            name="ck_hunt_case_decisions_verdict",
        ),
        sa.CheckConstraint(
            "confidence IN ('high', 'medium', 'low')", name="ck_hunt_case_decisions_confidence"
        ),
    )
    op.create_index(
        "ix_hunt_case_decisions_organization_id", "hunt_case_decisions", ["organization_id"]
    )

    for tbl in ("hunt_queue_items", "hunt_internal_searches", "hunt_case_decisions"):
        op.execute(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;")
        op.execute(
            f"""
            CREATE POLICY {tbl}_tenant_isolation ON {tbl}
            USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
            WITH CHECK (
                organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
            );
            """
        )


def downgrade() -> None:
    for tbl in ("hunt_case_decisions", "hunt_internal_searches", "hunt_queue_items"):
        op.execute(f"DROP POLICY IF EXISTS {tbl}_tenant_isolation ON {tbl};")
    op.drop_index("ix_hunt_case_decisions_organization_id", table_name="hunt_case_decisions")
    op.drop_table("hunt_case_decisions")
    op.drop_index("ix_hunt_internal_searches_case_id", table_name="hunt_internal_searches")
    op.drop_index("ix_hunt_internal_searches_organization_id", table_name="hunt_internal_searches")
    op.drop_table("hunt_internal_searches")
    op.drop_index("ix_hunt_queue_items_org_status", table_name="hunt_queue_items")
    op.drop_index("ix_hunt_queue_items_organization_id", table_name="hunt_queue_items")
    op.drop_table("hunt_queue_items")
