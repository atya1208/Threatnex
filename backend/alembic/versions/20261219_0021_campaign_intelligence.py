"""m26 campaign intelligence profiles and chronological kill-chain links with hybrid RLS

Revision ID: 20261219_0021
Revises: 20261219_0020
Create Date: 2026-12-19 16:25:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0021"
down_revision: str | Sequence[str] | None = "20261219_0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_READ_EXPR = (
    "organization_id IS NULL "
    "OR organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
)
_WRITE_EXPR = (
    "(organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid) "
    "OR (organization_id IS NULL "
    "AND current_setting('app.current_user_role', true) = 'admin')"
)


def upgrade() -> None:
    op.create_table(
        "campaigns",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("slug", sa.String(length=160), nullable=False),
        sa.Column(
            "aliases",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "campaign_type",
            sa.String(length=32),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=24),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("objective", sa.Text(), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "target_sectors",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "target_regions",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "cve_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "mitre_techniques",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("first_observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("confidence", sa.Integer(), server_default=sa.text("50"), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'analyst_assessment'"),
            nullable=False,
        ),
        sa.Column(
            "classification",
            sa.String(length=24),
            server_default=sa.text("'tlp_amber'"),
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
        sa.CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        sa.CheckConstraint("btrim(slug) <> '' AND slug = lower(slug)", name="slug_normalized"),
        sa.CheckConstraint(
            "campaign_type IN ('espionage', 'ransomware', 'financial_fraud', 'supply_chain', "
            "'disinformation', 'sabotage', 'credential_harvesting', 'opportunistic', "
            "'other', 'unknown')",
            name="campaign_type_valid",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'suspected', 'contained', 'historic', 'unknown')",
            name="status_valid",
        ),
        sa.CheckConstraint(
            "first_observed_at IS NULL OR last_observed_at IS NULL "
            "OR last_observed_at >= first_observed_at",
            name="observed_window_valid",
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_campaigns_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_campaigns_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_campaigns"),
    )
    op.create_index(
        "uq_campaigns_shared_slug",
        "campaigns",
        ["slug"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NULL"),
    )
    op.create_index(
        "uq_campaigns_org_slug",
        "campaigns",
        ["organization_id", "slug"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )
    op.create_index("ix_campaigns_campaign_type", "campaigns", ["campaign_type"])
    op.create_index("ix_campaigns_status", "campaigns", ["status"])
    op.create_index("ix_campaigns_org_updated_at", "campaigns", ["organization_id", "updated_at"])
    op.execute("ALTER TABLE campaigns ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE campaigns FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY campaigns_read ON campaigns FOR SELECT USING ({_READ_EXPR})")
    op.execute(f"CREATE POLICY campaigns_insert ON campaigns FOR INSERT WITH CHECK ({_WRITE_EXPR})")
    op.execute(
        "CREATE POLICY campaigns_update ON campaigns "
        f"FOR UPDATE USING ({_WRITE_EXPR}) WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(f"CREATE POLICY campaigns_delete ON campaigns FOR DELETE USING ({_WRITE_EXPR})")

    op.create_table(
        "campaign_links",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("link_type", sa.String(length=24), nullable=False),
        sa.Column(
            "kill_chain_phase",
            sa.String(length=32),
            server_default=sa.text("'unspecified'"),
            nullable=False,
        ),
        sa.Column("threat_actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("malware_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("ioc_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("intelligence_item_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("certin_advisory_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source_name", sa.String(length=160), nullable=False),
        sa.Column("source_reference_url", sa.Text(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("confidence", sa.Integer(), server_default=sa.text("50"), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
        sa.Column("event_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.CheckConstraint(
            "link_type IN ('threat_actor_link', 'malware_link', 'ioc_link', "
            "'intel_item', 'certin_advisory', 'external_report', 'analyst_note')",
            name="link_type_valid",
        ),
        sa.CheckConstraint(
            "kill_chain_phase IN ('reconnaissance', 'resource_development', 'initial_access', "
            "'execution', 'persistence', 'privilege_escalation', 'defense_evasion', "
            "'credential_access', 'discovery', 'lateral_movement', 'collection', "
            "'command_and_control', 'exfiltration', 'impact', 'unspecified')",
            name="kill_chain_phase_valid",
        ),
        sa.CheckConstraint(
            "(link_type = 'threat_actor_link' AND malware_id IS NULL AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(link_type = 'malware_link' AND threat_actor_id IS NULL AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(link_type = 'ioc_link' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(link_type = 'intel_item' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND ioc_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(link_type = 'certin_advisory' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND ioc_id IS NULL AND intelligence_item_id IS NULL) OR "
            "(link_type IN ('external_report', 'analyst_note') AND threat_actor_id IS NULL "
            "AND malware_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL)",
            name="target_fk_consistency",
        ),
        sa.CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        sa.CheckConstraint("btrim(summary) <> ''", name="summary_not_blank"),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_campaign_links_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["campaign_id"],
            ["campaigns.id"],
            name="fk_campaign_links_campaign_id_campaigns",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_campaign_links_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["threat_actor_id"],
            ["threat_actors.id"],
            name="fk_campaign_links_threat_actor_id_threat_actors",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["malware_id"],
            ["malware_families.id"],
            name="fk_campaign_links_malware_id_malware_families",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"],
            ["iocs.id"],
            name="fk_campaign_links_ioc_id_iocs",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["intelligence_item_id"],
            ["intelligence_items.id"],
            name="fk_campaign_links_intelligence_item_id_intel_items",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["certin_advisory_id"],
            ["certin_advisories.id"],
            name="fk_campaign_links_certin_advisory_id_certin",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_campaign_links"),
    )
    op.create_index(
        "ix_campaign_links_timeline",
        "campaign_links",
        ["campaign_id", "event_at", "created_at"],
    )
    op.create_index("ix_campaign_links_actor_id", "campaign_links", ["threat_actor_id"])
    op.create_index("ix_campaign_links_malware_id", "campaign_links", ["malware_id"])
    op.create_index("ix_campaign_links_ioc_id", "campaign_links", ["ioc_id"])
    op.create_index("ix_campaign_links_intel_id", "campaign_links", ["intelligence_item_id"])
    op.create_index("ix_campaign_links_certin_id", "campaign_links", ["certin_advisory_id"])
    op.execute("ALTER TABLE campaign_links ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE campaign_links FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY campaign_links_read ON campaign_links FOR SELECT USING ({_READ_EXPR})"
    )
    op.execute(
        "CREATE POLICY campaign_links_insert ON campaign_links "
        f"FOR INSERT WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        "CREATE POLICY campaign_links_update ON campaign_links "
        f"FOR UPDATE USING ({_WRITE_EXPR}) WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        f"CREATE POLICY campaign_links_delete ON campaign_links FOR DELETE USING ({_WRITE_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS campaign_links_delete ON campaign_links")
    op.execute("DROP POLICY IF EXISTS campaign_links_update ON campaign_links")
    op.execute("DROP POLICY IF EXISTS campaign_links_insert ON campaign_links")
    op.execute("DROP POLICY IF EXISTS campaign_links_read ON campaign_links")
    op.execute("ALTER TABLE campaign_links NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE campaign_links DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_campaign_links_certin_id", table_name="campaign_links")
    op.drop_index("ix_campaign_links_intel_id", table_name="campaign_links")
    op.drop_index("ix_campaign_links_ioc_id", table_name="campaign_links")
    op.drop_index("ix_campaign_links_malware_id", table_name="campaign_links")
    op.drop_index("ix_campaign_links_actor_id", table_name="campaign_links")
    op.drop_index("ix_campaign_links_timeline", table_name="campaign_links")
    op.drop_table("campaign_links")

    op.execute("DROP POLICY IF EXISTS campaigns_delete ON campaigns")
    op.execute("DROP POLICY IF EXISTS campaigns_update ON campaigns")
    op.execute("DROP POLICY IF EXISTS campaigns_insert ON campaigns")
    op.execute("DROP POLICY IF EXISTS campaigns_read ON campaigns")
    op.execute("ALTER TABLE campaigns NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE campaigns DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_campaigns_org_updated_at", table_name="campaigns")
    op.drop_index("ix_campaigns_status", table_name="campaigns")
    op.drop_index("ix_campaigns_campaign_type", table_name="campaigns")
    op.drop_index("uq_campaigns_org_slug", table_name="campaigns")
    op.drop_index("uq_campaigns_shared_slug", table_name="campaigns")
    op.drop_table("campaigns")
