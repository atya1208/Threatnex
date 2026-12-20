"""m46 detection rules workbench with org-private FORCE RLS

Revision ID: 20261219_0033
Revises: 20261219_0032
Create Date: 2026-12-19 20:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0033"
down_revision: str | Sequence[str] | None = "20261219_0032"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "detection_rules",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("rule_code", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("rule_format", sa.String(length=24), nullable=False),
        sa.Column("rule_content", sa.Text(), nullable=False),
        sa.Column(
            "severity",
            sa.String(length=16),
            server_default=sa.text("'medium'"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'draft'"),
            nullable=False,
        ),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'analyst_draft'"),
            nullable=False,
        ),
        sa.Column(
            "tlp",
            sa.String(length=24),
            server_default=sa.text("'tlp_amber'"),
            nullable=False,
        ),
        sa.Column(
            "mitre_technique_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "linked_entity_type",
            sa.String(length=32),
            server_default=sa.text("'none'"),
            nullable=False,
        ),
        sa.Column("linked_entity_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("author_notes", sa.Text(), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewed_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
        sa.CheckConstraint("btrim(rule_code) <> ''", name="rule_code_not_blank"),
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint("btrim(rule_content) <> ''", name="content_not_blank"),
        sa.CheckConstraint("char_length(rule_content) <= 32000", name="content_max_len"),
        sa.CheckConstraint(
            "rule_format IN ('yara', 'sigma', 'snort', 'kql_hunt', 'suricata')",
            name="format_valid",
        ),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="severity_valid",
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'reviewed', 'active', 'deprecated')",
            name="status_valid",
        ),
        sa.CheckConstraint(
            "epistemic_label IN ('analyst_draft', 'tested_detection')",
            name="epistemic_valid",
        ),
        sa.CheckConstraint(
            "tlp IN ('tlp_clear', 'tlp_green', 'tlp_amber', 'tlp_amber_strict', 'tlp_red')",
            name="tlp_valid",
        ),
        sa.CheckConstraint(
            "linked_entity_type IN ('none', 'malware', 'campaign', 'hunt_case', "
            "'report', 'threat_actor', 'vulnerability')",
            name="linked_entity_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_detection_rules_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_detection_rules_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by_user_id"],
            ["users.id"],
            name="fk_detection_rules_reviewed_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_detection_rules"),
    )
    op.create_index(
        "uq_detection_rules_org_code",
        "detection_rules",
        ["organization_id", "rule_code"],
        unique=True,
    )
    op.create_index(
        "ix_detection_rules_org_fmt_status",
        "detection_rules",
        ["organization_id", "rule_format", "status"],
    )
    op.create_index(
        "ix_detection_rules_org_linked",
        "detection_rules",
        ["organization_id", "linked_entity_type", "linked_entity_id"],
    )
    op.execute("ALTER TABLE detection_rules ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE detection_rules FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY detection_rules_tenant_isolation ON detection_rules "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS detection_rules_tenant_isolation ON detection_rules")
    op.execute("ALTER TABLE detection_rules NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE detection_rules DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_detection_rules_org_linked", table_name="detection_rules")
    op.drop_index("ix_detection_rules_org_fmt_status", table_name="detection_rules")
    op.drop_index("uq_detection_rules_org_code", table_name="detection_rules")
    op.drop_table("detection_rules")
