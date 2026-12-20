"""m28 mitre attack explorer catalog and evidence-backed mappings with hybrid RLS

Revision ID: 20261219_0028
Revises: 20261219_0027
Create Date: 2026-12-19 16:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0028"
down_revision: str | Sequence[str] | None = "20261219_0027"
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
_CATALOG_WRITE_EXPR = (
    "(organization_id IS NULL "
    "AND current_setting('app.current_user_role', true) = 'admin') "
    "OR (organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid "
    "AND current_setting('app.current_user_role', true) = 'admin')"
)


def _enable_hybrid_rls(table: str, *, admin_only_write: bool = False) -> None:
    write_expr = _CATALOG_WRITE_EXPR if admin_only_write else _WRITE_EXPR
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY {table}_read ON {table} FOR SELECT USING ({_READ_EXPR})")
    op.execute(f"CREATE POLICY {table}_insert ON {table} FOR INSERT WITH CHECK ({write_expr})")
    op.execute(
        f"CREATE POLICY {table}_update ON {table} "
        f"FOR UPDATE USING ({write_expr}) WITH CHECK ({write_expr})"
    )
    op.execute(f"CREATE POLICY {table}_delete ON {table} FOR DELETE USING ({write_expr})")


def _disable_hybrid_rls(table: str) -> None:
    for suffix in ("delete", "update", "insert", "read"):
        op.execute(f"DROP POLICY IF EXISTS {table}_{suffix} ON {table}")
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def upgrade() -> None:
    # 1. mitre_tactics (hybrid RLS; admin-only writes)
    op.create_table(
        "mitre_tactics",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("tactic_id", sa.String(length=16), nullable=False),
        sa.Column(
            "domain",
            sa.String(length=24),
            server_default=sa.text("'enterprise'"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("short_name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("display_order", sa.Integer(), nullable=False),
        sa.Column(
            "attack_version",
            sa.String(length=32),
            server_default=sa.text("'v20.1'"),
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
        sa.CheckConstraint("tactic_id ~ '^TA[0-9]{4}$'", name="tactic_id_format"),
        sa.CheckConstraint("domain IN ('enterprise', 'mobile', 'ics')", name="domain_valid"),
        sa.CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        sa.CheckConstraint("btrim(short_name) <> ''", name="short_name_not_blank"),
        sa.CheckConstraint("display_order >= 1", name="display_order_pos"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_mitre_tactics_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_mitre_tactics"),
    )
    op.create_index(
        "uq_mitre_tactics_shared",
        "mitre_tactics",
        ["domain", "tactic_id"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NULL"),
    )
    op.create_index(
        "uq_mitre_tactics_org",
        "mitre_tactics",
        ["organization_id", "domain", "tactic_id"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )
    op.create_index("ix_mitre_tactics_domain_order", "mitre_tactics", ["domain", "display_order"])
    _enable_hybrid_rls("mitre_tactics", admin_only_write=True)

    # 2. mitre_techniques (hybrid RLS; admin-only writes)
    op.create_table(
        "mitre_techniques",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("technique_id", sa.String(length=24), nullable=False),
        sa.Column("parent_technique_id", sa.String(length=16), nullable=True),
        sa.Column(
            "is_subtechnique",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "domain",
            sa.String(length=24),
            server_default=sa.text("'enterprise'"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column(
            "tactic_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "platforms",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("detection_guidance", sa.Text(), nullable=True),
        sa.Column(
            "is_deprecated",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "is_revoked",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "attack_version",
            sa.String(length=32),
            server_default=sa.text("'v20.1'"),
            nullable=False,
        ),
        sa.Column(
            "catalog_source",
            sa.String(length=64),
            server_default=sa.text("'curated_starter'"),
            nullable=False,
        ),
        sa.Column("reference_url", sa.Text(), nullable=True),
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
            "technique_id ~ '^T[0-9]{4}(\\.[0-9]{3})?$'",
            name="technique_id_format",
        ),
        sa.CheckConstraint(
            "parent_technique_id IS NULL OR parent_technique_id ~ '^T[0-9]{4}$'",
            name="parent_id_format",
        ),
        sa.CheckConstraint(
            "(is_subtechnique = false AND parent_technique_id IS NULL) OR "
            "(is_subtechnique = true AND parent_technique_id IS NOT NULL)",
            name="subtechnique_parent_consistency",
        ),
        sa.CheckConstraint("domain IN ('enterprise', 'mobile', 'ics')", name="domain_valid"),
        sa.CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_mitre_techniques_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_mitre_techniques"),
    )
    op.create_index(
        "uq_mitre_tech_shared",
        "mitre_techniques",
        ["domain", "technique_id"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NULL"),
    )
    op.create_index(
        "uq_mitre_tech_org",
        "mitre_techniques",
        ["organization_id", "domain", "technique_id"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )
    op.create_index(
        "ix_mitre_tech_dom_sub_id",
        "mitre_techniques",
        ["domain", "is_subtechnique", "technique_id"],
    )
    op.create_index(
        "ix_mitre_tech_parent_id",
        "mitre_techniques",
        ["parent_technique_id"],
    )
    _enable_hybrid_rls("mitre_techniques", admin_only_write=True)

    # 3. mitre_mappings (hybrid RLS; analyst org-only, admin shared or org)
    op.create_table(
        "mitre_mappings",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("technique_id", sa.String(length=24), nullable=False),
        sa.Column("tactic_id", sa.String(length=16), nullable=True),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("threat_actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("malware_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("ioc_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("intelligence_item_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("certin_advisory_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("hunt_case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source_name", sa.String(length=160), nullable=False),
        sa.Column("source_reference_url", sa.Text(), nullable=True),
        sa.Column("evidence_summary", sa.Text(), nullable=False),
        sa.Column(
            "confidence",
            sa.Integer(),
            server_default=sa.text("50"),
            nullable=False,
        ),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'analyst_assessment'"),
            nullable=False,
        ),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True),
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
            "technique_id ~ '^T[0-9]{4}(\\.[0-9]{3})?$'",
            name="technique_id_format",
        ),
        sa.CheckConstraint(
            "tactic_id IS NULL OR tactic_id ~ '^TA[0-9]{4}$'",
            name="tactic_id_format",
        ),
        sa.CheckConstraint(
            "entity_type IN ('threat_actor', 'malware', 'campaign', 'vulnerability', "
            "'ioc', 'intel_item', 'certin_advisory', 'hunt_case')",
            name="entity_type_valid",
        ),
        sa.CheckConstraint(
            "(entity_type = 'threat_actor' AND malware_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'malware' AND threat_actor_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'campaign' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND vulnerability_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'vulnerability' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'ioc' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND vulnerability_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'intel_item' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND vulnerability_id IS NULL AND ioc_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'certin_advisory' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND vulnerability_id IS NULL AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'hunt_case' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND vulnerability_id IS NULL AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL)",
            name="target_fk_consistency",
        ),
        sa.CheckConstraint("btrim(source_name) <> ''", name="source_not_blank"),
        sa.CheckConstraint("btrim(evidence_summary) <> ''", name="summary_not_blank"),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_mitre_mappings_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_mitre_mappings_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["threat_actor_id"],
            ["threat_actors.id"],
            name="fk_mitre_mappings_threat_actor_id_threat_actors",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["malware_id"],
            ["malware_families.id"],
            name="fk_mitre_mappings_malware_id_malware_families",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["campaign_id"],
            ["campaigns.id"],
            name="fk_mitre_mappings_campaign_id_campaigns",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name="fk_mitre_mappings_vulnerability_id_vulnerabilities",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"],
            ["iocs.id"],
            name="fk_mitre_mappings_ioc_id_iocs",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["intelligence_item_id"],
            ["intelligence_items.id"],
            name="fk_mitre_mappings_intelligence_item_id_intelligence_items",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["certin_advisory_id"],
            ["certin_advisories.id"],
            name="fk_mitre_mappings_certin_advisory_id_certin_advisories",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["hunt_case_id"],
            ["hunt_cases.id"],
            name="fk_mitre_mappings_hunt_case_id_hunt_cases",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_mitre_mappings"),
    )
    op.create_index("ix_mitre_mappings_technique_id", "mitre_mappings", ["technique_id"])
    op.create_index("ix_mitre_mappings_tactic_id", "mitre_mappings", ["tactic_id"])
    op.create_index("ix_mitre_mappings_entity_type", "mitre_mappings", ["entity_type"])
    op.create_index(
        "ix_mitre_mappings_org_created_at",
        "mitre_mappings",
        ["organization_id", "created_at"],
    )
    for fk_col in (
        "threat_actor_id",
        "malware_id",
        "campaign_id",
        "vulnerability_id",
        "ioc_id",
        "intelligence_item_id",
        "certin_advisory_id",
        "hunt_case_id",
    ):
        op.create_index(f"ix_mitre_mappings_{fk_col}", "mitre_mappings", [fk_col])
    _enable_hybrid_rls("mitre_mappings", admin_only_write=False)


def downgrade() -> None:
    _disable_hybrid_rls("mitre_mappings")
    for fk_col in (
        "hunt_case_id",
        "certin_advisory_id",
        "intelligence_item_id",
        "ioc_id",
        "vulnerability_id",
        "campaign_id",
        "malware_id",
        "threat_actor_id",
    ):
        op.drop_index(f"ix_mitre_mappings_{fk_col}", table_name="mitre_mappings")
    op.drop_index("ix_mitre_mappings_org_created_at", table_name="mitre_mappings")
    op.drop_index("ix_mitre_mappings_entity_type", table_name="mitre_mappings")
    op.drop_index("ix_mitre_mappings_tactic_id", table_name="mitre_mappings")
    op.drop_index("ix_mitre_mappings_technique_id", table_name="mitre_mappings")
    op.drop_table("mitre_mappings")

    _disable_hybrid_rls("mitre_techniques")
    op.drop_index("ix_mitre_tech_parent_id", table_name="mitre_techniques")
    op.drop_index("ix_mitre_tech_dom_sub_id", table_name="mitre_techniques")
    op.drop_index("uq_mitre_tech_org", table_name="mitre_techniques")
    op.drop_index("uq_mitre_tech_shared", table_name="mitre_techniques")
    op.drop_table("mitre_techniques")

    _disable_hybrid_rls("mitre_tactics")
    op.drop_index("ix_mitre_tactics_domain_order", table_name="mitre_tactics")
    op.drop_index("uq_mitre_tactics_org", table_name="mitre_tactics")
    op.drop_index("uq_mitre_tactics_shared", table_name="mitre_tactics")
    op.drop_table("mitre_tactics")
