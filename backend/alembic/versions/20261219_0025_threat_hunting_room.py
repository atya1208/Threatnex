"""p3 dedicated threat hunting room and retention hooks with org-private RLS

Revision ID: 20261219_0025
Revises: 20261219_0024
Create Date: 2026-12-19 15:25:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0025"
down_revision: str | Sequence[str] | None = "20261219_0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = (
    "organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
)


def _enable_org_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY {table}_tenant_isolation ON {table} "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def _disable_org_rls(table: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table}")
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def upgrade() -> None:
    # 1. Extend intelligence_bookmarks (M18 preservation hooks)
    op.add_column(
        "intelligence_bookmarks",
        sa.Column("is_preserved", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.add_column(
        "intelligence_bookmarks",
        sa.Column("retention_hold_reason", sa.Text(), nullable=True),
    )
    op.add_column(
        "intelligence_bookmarks",
        sa.Column("preserved_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "intelligence_bookmarks",
        sa.Column("preserved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "intelligence_bookmarks",
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_intelligence_bookmarks_preserved_by_user_id_users",
        "intelligence_bookmarks",
        "users",
        ["preserved_by_user_id"],
        ["id"],
        ondelete="SET NULL",
    )

    # 2. hunt_cases (M30)
    op.create_table(
        "hunt_cases",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_code", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("hypothesis", sa.Text(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=20), server_default=sa.text("'open'"), nullable=False),
        sa.Column(
            "priority", sa.String(length=16), server_default=sa.text("'medium'"), nullable=False
        ),
        sa.Column(
            "classification",
            sa.String(length=24),
            server_default=sa.text("'tlp_amber'"),
            nullable=False,
        ),
        sa.Column(
            "tags",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "detection_artifacts",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("assigned_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("cloned_from_case_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("is_preserved", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("retention_hold_reason", sa.Text(), nullable=True),
        sa.Column("preserved_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("preserved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.CheckConstraint("btrim(case_code) <> ''", name="case_code_not_blank"),
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint(
            "status IN ('open', 'active', 'monitoring', 'closed')", name="status_valid"
        ),
        sa.CheckConstraint(
            "priority IN ('low', 'medium', 'high', 'critical')", name="priority_valid"
        ),
        sa.CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_hunt_cases_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"],
            ["users.id"],
            name="fk_hunt_cases_owner_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["assigned_user_id"],
            ["users.id"],
            name="fk_hunt_cases_assigned_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["cloned_from_case_id"],
            ["hunt_cases.id"],
            name="fk_hunt_cases_cloned_from_case_id_hunt_cases",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["preserved_by_user_id"],
            ["users.id"],
            name="fk_hunt_cases_preserved_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_hunt_cases"),
    )
    op.create_index(
        "uq_hunt_cases_org_code", "hunt_cases", ["organization_id", "case_code"], unique=True
    )
    op.create_index(
        "ix_hunt_cases_org_status_updated",
        "hunt_cases",
        ["organization_id", "status", "updated_at"],
    )
    op.create_index("ix_hunt_cases_owner_user_id", "hunt_cases", ["owner_user_id"])
    _enable_org_rls("hunt_cases")

    # 3. hunt_nodes (M31-M32)
    op.create_table(
        "hunt_nodes",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("node_type", sa.String(length=32), nullable=False),
        sa.Column("node_key", sa.String(length=255), nullable=False),
        sa.Column("label", sa.String(length=240), nullable=False),
        sa.Column("defanged_value", sa.Text(), nullable=True),
        sa.Column("ioc_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("threat_actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("malware_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("certin_advisory_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("intelligence_item_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("source_name", sa.String(length=160), nullable=False),
        sa.Column("reference_url", sa.Text(), nullable=True),
        sa.Column("confidence", sa.Integer(), server_default=sa.text("50"), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
        sa.Column(
            "collected_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("position_x", sa.Float(), nullable=True),
        sa.Column("position_y", sa.Float(), nullable=True),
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
            "node_type IN ('ioc', 'domain', 'ip', 'asn', 'certificate', 'url', 'hash', 'email', "
            "'threat_actor', 'malware', 'campaign', 'vulnerability', 'certin_advisory', "
            "'intel_item', 'custom_artifact')",
            name="node_type_valid",
        ),
        sa.CheckConstraint("btrim(node_key) <> ''", name="node_key_not_blank"),
        sa.CheckConstraint("btrim(label) <> ''", name="label_not_blank"),
        sa.CheckConstraint("btrim(source_name) <> ''", name="source_not_blank"),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_hunt_nodes_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["hunt_cases.id"],
            name="fk_hunt_nodes_case_id_hunt_cases",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_hunt_nodes_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"], ["iocs.id"], name="fk_hunt_nodes_ioc_id_iocs", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["threat_actor_id"],
            ["threat_actors.id"],
            name="fk_hunt_nodes_actor_id_threat_actors",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["malware_id"],
            ["malware_families.id"],
            name="fk_hunt_nodes_malware_id_malware_families",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["campaign_id"],
            ["campaigns.id"],
            name="fk_hunt_nodes_campaign_id_campaigns",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name="fk_hunt_nodes_vuln_id_vulnerabilities",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["certin_advisory_id"],
            ["certin_advisories.id"],
            name="fk_hunt_nodes_certin_id_certin_advisories",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["intelligence_item_id"],
            ["intelligence_items.id"],
            name="fk_hunt_nodes_intel_item_id_intel_items",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_hunt_nodes"),
    )
    op.create_index("uq_hunt_nodes_case_key", "hunt_nodes", ["case_id", "node_key"], unique=True)
    op.create_index("ix_hunt_nodes_case_type", "hunt_nodes", ["case_id", "node_type"])
    op.create_index("ix_hunt_nodes_org_case", "hunt_nodes", ["organization_id", "case_id"])
    _enable_org_rls("hunt_nodes")

    # 4. hunt_edges (M31-M32)
    op.create_table(
        "hunt_edges",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_node_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_node_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("relation_type", sa.String(length=32), nullable=False),
        sa.Column("label", sa.String(length=160), nullable=True),
        sa.Column("is_hypothesis", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("source_name", sa.String(length=160), nullable=False),
        sa.Column("reference_url", sa.Text(), nullable=True),
        sa.Column("confidence", sa.Integer(), server_default=sa.text("50"), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
        sa.Column(
            "collected_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("source_node_id <> target_node_id", name="no_self_loop"),
        sa.CheckConstraint(
            "relation_type IN ('resolves_to', 'hosted_in_asn', 'uses_certificate', "
            "'shares_certificate', 'attributed_to', 'delivers', 'part_of_campaign', "
            "'exploits_cve', 'references', 'co_occurs_with', 'analyst_hypothesis')",
            name="relation_type_valid",
        ),
        sa.CheckConstraint("btrim(source_name) <> ''", name="source_not_blank"),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_hunt_edges_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["hunt_cases.id"],
            name="fk_hunt_edges_case_id_hunt_cases",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_node_id"],
            ["hunt_nodes.id"],
            name="fk_hunt_edges_source_node_id_hunt_nodes",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["target_node_id"],
            ["hunt_nodes.id"],
            name="fk_hunt_edges_target_node_id_hunt_nodes",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_hunt_edges_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_hunt_edges"),
    )
    op.create_index(
        "uq_hunt_edges_case_rel",
        "hunt_edges",
        ["case_id", "source_node_id", "target_node_id", "relation_type"],
        unique=True,
    )
    op.create_index("ix_hunt_edges_case_id", "hunt_edges", ["case_id"])
    op.create_index("ix_hunt_edges_source_node_id", "hunt_edges", ["source_node_id"])
    op.create_index("ix_hunt_edges_target_node_id", "hunt_edges", ["target_node_id"])
    _enable_org_rls("hunt_edges")

    # 5. hunt_evidence (M33)
    op.create_table(
        "hunt_evidence",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("node_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("collection_method", sa.String(length=32), nullable=False),
        sa.Column("source_name", sa.String(length=160), nullable=False),
        sa.Column("reference_url", sa.Text(), nullable=True),
        sa.Column("defanged_indicator", sa.Text(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "collected_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("confidence", sa.Integer(), server_default=sa.text("50"), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
        sa.Column("is_preserved", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("retention_hold_reason", sa.Text(), nullable=True),
        sa.Column("preserved_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("preserved_at", sa.DateTime(timezone=True), nullable=True),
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
            "collection_method IN ('api_enrichment', 'manual_pivot', 'feed_ingest', "
            "'certin_advisory', 'analyst_observation', 'sandbox_note', 'external_report')",
            name="method_valid",
        ),
        sa.CheckConstraint("btrim(source_name) <> ''", name="source_not_blank"),
        sa.CheckConstraint("btrim(summary) <> ''", name="summary_not_blank"),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_hunt_evidence_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["hunt_cases.id"],
            name="fk_hunt_evidence_case_id_hunt_cases",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["node_id"],
            ["hunt_nodes.id"],
            name="fk_hunt_evidence_node_id_hunt_nodes",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_hunt_evidence_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["preserved_by_user_id"],
            ["users.id"],
            name="fk_hunt_evidence_preserved_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_hunt_evidence"),
    )
    op.create_index("ix_hunt_evidence_case_collected", "hunt_evidence", ["case_id", "collected_at"])
    _enable_org_rls("hunt_evidence")

    # 6. hunt_timeline_events (M34-M35)
    op.create_table(
        "hunt_timeline_events",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("step_number", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("details", sa.Text(), nullable=True),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'observed_fact'"),
            nullable=False,
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("step_number >= 1", name="step_positive"),
        sa.CheckConstraint(
            "event_type IN ('case_created', 'case_updated', 'case_cloned', 'status_changed', "
            "'node_added', 'edge_added', 'pivot_executed', 'pivot_manual', 'pivot_unavailable', "
            "'evidence_added', 'analyst_note', 'decision', 'preserved', 'report_linked')",
            name="event_type_valid",
        ),
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_hunt_timeline_events_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["hunt_cases.id"],
            name="fk_hunt_timeline_events_case_id_hunt_cases",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name="fk_hunt_timeline_events_actor_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_hunt_timeline_events"),
    )
    op.create_index(
        "uq_hunt_timeline_case_step",
        "hunt_timeline_events",
        ["case_id", "step_number"],
        unique=True,
    )
    op.create_index(
        "ix_hunt_timeline_case_occurred", "hunt_timeline_events", ["case_id", "occurred_at"]
    )
    _enable_org_rls("hunt_timeline_events")

    # 7. retention_policies (M18 / M30 / M33 / M08)
    op.create_table(
        "retention_policies",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("data_class", sa.String(length=32), nullable=False),
        sa.Column("retention_hours", sa.Integer(), server_default=sa.text("48"), nullable=False),
        sa.Column(
            "auto_cleanup_enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column(
            "protect_case_evidence", sa.Boolean(), server_default=sa.text("true"), nullable=False
        ),
        sa.Column(
            "protect_report_linked", sa.Boolean(), server_default=sa.text("true"), nullable=False
        ),
        sa.Column("updated_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
            "data_class IN ('transient_noise', 'intelligence_items', 'bookmarks', "
            "'enrichment_cache', 'hunt_evidence')",
            name="data_class_valid",
        ),
        sa.CheckConstraint(
            "retention_hours >= 1 AND retention_hours <= 87600", name="retention_hours_range"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_retention_policies_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_user_id"],
            ["users.id"],
            name="fk_retention_policies_updated_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_retention_policies"),
    )
    op.create_index(
        "uq_retention_policies_org_class",
        "retention_policies",
        ["organization_id", "data_class"],
        unique=True,
    )
    _enable_org_rls("retention_policies")


def downgrade() -> None:
    _disable_org_rls("retention_policies")
    op.drop_index("uq_retention_policies_org_class", table_name="retention_policies")
    op.drop_table("retention_policies")

    _disable_org_rls("hunt_timeline_events")
    op.drop_index("ix_hunt_timeline_case_occurred", table_name="hunt_timeline_events")
    op.drop_index("uq_hunt_timeline_case_step", table_name="hunt_timeline_events")
    op.drop_table("hunt_timeline_events")

    _disable_org_rls("hunt_evidence")
    op.drop_index("ix_hunt_evidence_case_collected", table_name="hunt_evidence")
    op.drop_table("hunt_evidence")

    _disable_org_rls("hunt_edges")
    op.drop_index("ix_hunt_edges_target_node_id", table_name="hunt_edges")
    op.drop_index("ix_hunt_edges_source_node_id", table_name="hunt_edges")
    op.drop_index("ix_hunt_edges_case_id", table_name="hunt_edges")
    op.drop_index("uq_hunt_edges_case_rel", table_name="hunt_edges")
    op.drop_table("hunt_edges")

    _disable_org_rls("hunt_nodes")
    op.drop_index("ix_hunt_nodes_org_case", table_name="hunt_nodes")
    op.drop_index("ix_hunt_nodes_case_type", table_name="hunt_nodes")
    op.drop_index("uq_hunt_nodes_case_key", table_name="hunt_nodes")
    op.drop_table("hunt_nodes")

    _disable_org_rls("hunt_cases")
    op.drop_index("ix_hunt_cases_owner_user_id", table_name="hunt_cases")
    op.drop_index("ix_hunt_cases_org_status_updated", table_name="hunt_cases")
    op.drop_index("uq_hunt_cases_org_code", table_name="hunt_cases")
    op.drop_table("hunt_cases")

    op.drop_constraint(
        "fk_intelligence_bookmarks_preserved_by_user_id_users",
        "intelligence_bookmarks",
        type_="foreignkey",
    )
    op.drop_column("intelligence_bookmarks", "expires_at")
    op.drop_column("intelligence_bookmarks", "preserved_at")
    op.drop_column("intelligence_bookmarks", "preserved_by_user_id")
    op.drop_column("intelligence_bookmarks", "retention_hold_reason")
    op.drop_column("intelligence_bookmarks", "is_preserved")
