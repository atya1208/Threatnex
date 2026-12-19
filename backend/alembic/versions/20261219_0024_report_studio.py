"""p2 report studio and export engine schema with fail-closed org-private RLS

Revision ID: 20261219_0024
Revises: 20261219_0023
Create Date: 2026-12-19 15:15:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0024"
down_revision: str | Sequence[str] | None = "20261219_0023"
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
    op.create_table(
        "threat_reports",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("parent_report_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("report_number", sa.String(length=64), nullable=False),
        sa.Column("template_key", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("subtitle", sa.String(length=240), nullable=True),
        sa.Column(
            "workflow_status",
            sa.String(length=20),
            server_default=sa.text("'draft'"),
            nullable=False,
        ),
        sa.Column("version_number", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column(
            "classification",
            sa.String(length=24),
            server_default=sa.text("'tlp_amber'"),
            nullable=False,
        ),
        sa.Column("handling_note", sa.String(length=240), nullable=True),
        sa.Column("reporting_period_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reporting_period_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("confidence", sa.Integer(), server_default=sa.text("50"), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'analyst_assessment'"),
            nullable=False,
        ),
        sa.Column(
            "source_context_type",
            sa.String(length=32),
            server_default=sa.text("'blank'"),
            nullable=False,
        ),
        sa.Column("source_context_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "sections",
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
        sa.Column(
            "visuals_config",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("author_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewer_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("approver_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("review_notes", sa.Text(), nullable=True),
        sa.Column("is_preserved", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("retention_hold_reason", sa.Text(), nullable=True),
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
        sa.CheckConstraint("btrim(report_number) <> ''", name="report_num_not_blank"),
        sa.CheckConstraint("btrim(template_key) <> ''", name="template_not_blank"),
        sa.CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        sa.CheckConstraint(
            "workflow_status IN ('draft', 'reviewed', 'approved', 'superseded')",
            name="status_valid",
        ),
        sa.CheckConstraint("version_number >= 1", name="version_positive"),
        sa.CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        sa.CheckConstraint(
            "reporting_period_start IS NULL OR reporting_period_end IS NULL "
            "OR reporting_period_end >= reporting_period_start",
            name="period_valid",
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        sa.CheckConstraint(
            "source_context_type IN ('blank', 'ioc', 'threat_actor', 'malware', 'campaign', "
            "'vulnerability', 'certin_advisory', 'intel_item', 'hunt_case')",
            name="context_type_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_threat_reports_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["parent_report_id"],
            ["threat_reports.id"],
            name="fk_threat_reports_parent_report_id_threat_reports",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["author_user_id"],
            ["users.id"],
            name="fk_threat_reports_author_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["reviewer_user_id"],
            ["users.id"],
            name="fk_threat_reports_reviewer_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["approver_user_id"],
            ["users.id"],
            name="fk_threat_reports_approver_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_threat_reports"),
    )
    op.create_index(
        "uq_threat_reports_org_num_ver",
        "threat_reports",
        ["organization_id", "report_number", "version_number"],
        unique=True,
    )
    op.create_index(
        "ix_threat_reports_org_status_updated",
        "threat_reports",
        ["organization_id", "workflow_status", "updated_at"],
    )
    op.create_index("ix_threat_reports_template_key", "threat_reports", ["template_key"])
    op.create_index(
        "ix_threat_reports_context",
        "threat_reports",
        ["source_context_type", "source_context_id"],
    )
    _enable_org_rls("threat_reports")

    op.create_table(
        "report_evidence_links",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("report_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("citation_key", sa.String(length=32), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("ioc_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("intelligence_item_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("certin_advisory_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("threat_actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("malware_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title_snapshot", sa.Text(), nullable=False),
        sa.Column("source_name_snapshot", sa.String(length=160), nullable=False),
        sa.Column("reference_url_snapshot", sa.Text(), nullable=True),
        sa.Column("defanged_indicator_snapshot", sa.Text(), nullable=True),
        sa.Column("observed_at_snapshot", sa.DateTime(timezone=True), nullable=True),
        sa.Column("collected_at_snapshot", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
        sa.Column("confidence", sa.Integer(), server_default=sa.text("50"), nullable=False),
        sa.Column("excerpt", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("btrim(citation_key) <> ''", name="citation_not_blank"),
        sa.CheckConstraint("btrim(title_snapshot) <> ''", name="title_not_blank"),
        sa.CheckConstraint("btrim(source_name_snapshot) <> ''", name="source_not_blank"),
        sa.CheckConstraint(
            "entity_type IN ('ioc', 'intel_item', 'certin_advisory', 'threat_actor', "
            "'malware', 'campaign', 'vulnerability', 'external_reference', 'analyst_note')",
            name="entity_type_valid",
        ),
        sa.CheckConstraint(
            "(entity_type = 'ioc' AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL "
            "AND threat_actor_id IS NULL AND malware_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL) OR "
            "(entity_type = 'intel_item' AND ioc_id IS NULL AND certin_advisory_id IS NULL "
            "AND threat_actor_id IS NULL AND malware_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL) OR "
            "(entity_type = 'certin_advisory' AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND threat_actor_id IS NULL AND malware_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL) OR "
            "(entity_type = 'threat_actor' AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND malware_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL) OR "
            "(entity_type = 'malware' AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND threat_actor_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL) OR "
            "(entity_type = 'campaign' AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND vulnerability_id IS NULL) OR "
            "(entity_type = 'vulnerability' AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL) OR "
            "(entity_type IN ('external_reference', 'analyst_note') AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL "
            "AND threat_actor_id IS NULL AND malware_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL)",
            name="target_fk_consistency",
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_report_evidence_links_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["report_id"],
            ["threat_reports.id"],
            name="fk_report_evidence_links_report_id_threat_reports",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_report_evidence_links_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"],
            ["iocs.id"],
            name="fk_report_evidence_links_ioc_id_iocs",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["intelligence_item_id"],
            ["intelligence_items.id"],
            name="fk_report_evidence_links_intel_item_id_intel_items",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["certin_advisory_id"],
            ["certin_advisories.id"],
            name="fk_report_evidence_links_certin_id_certin_advisories",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["threat_actor_id"],
            ["threat_actors.id"],
            name="fk_report_evidence_links_actor_id_threat_actors",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["malware_id"],
            ["malware_families.id"],
            name="fk_report_evidence_links_malware_id_malware_families",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["campaign_id"],
            ["campaigns.id"],
            name="fk_report_evidence_links_campaign_id_campaigns",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name="fk_report_evidence_links_vuln_id_vulnerabilities",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_report_evidence_links"),
    )
    op.create_index(
        "uq_report_evidence_citation",
        "report_evidence_links",
        ["report_id", "citation_key"],
        unique=True,
    )
    op.create_index(
        "ix_report_evidence_report_created",
        "report_evidence_links",
        ["report_id", "created_at"],
    )
    _enable_org_rls("report_evidence_links")

    op.create_table(
        "report_versions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("report_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("workflow_status", sa.String(length=20), nullable=False),
        sa.Column(
            "snapshot_payload",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("snapshot_sha256", sa.String(length=64), nullable=False),
        sa.Column("recorded_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("change_summary", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("version_number >= 1", name="version_positive"),
        sa.CheckConstraint(
            "workflow_status IN ('draft', 'reviewed', 'approved', 'superseded')",
            name="status_valid",
        ),
        sa.CheckConstraint(
            "snapshot_sha256 ~ '^[0-9a-f]{64}$'",
            name="sha256_hex",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_report_versions_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["report_id"],
            ["threat_reports.id"],
            name="fk_report_versions_report_id_threat_reports",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["recorded_by_user_id"],
            ["users.id"],
            name="fk_report_versions_recorded_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_report_versions"),
    )
    op.create_index(
        "uq_report_versions_report_ver",
        "report_versions",
        ["report_id", "version_number"],
        unique=True,
    )
    _enable_org_rls("report_versions")

    op.create_table(
        "report_export_jobs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("report_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("export_format", sa.String(length=10), nullable=False),
        sa.Column(
            "visual_style",
            sa.String(length=24),
            server_default=sa.text("'monochrome_print'"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("sha256_checksum", sa.String(length=64), nullable=True),
        sa.Column("file_size_bytes", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("exported_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "exported_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("version_number >= 1", name="version_positive"),
        sa.CheckConstraint("export_format IN ('docx', 'pdf', 'html')", name="format_valid"),
        sa.CheckConstraint(
            "visual_style IN ('monochrome_print', 'color_ops')",
            name="style_valid",
        ),
        sa.CheckConstraint("status IN ('completed', 'failed')", name="status_valid"),
        sa.CheckConstraint("btrim(filename) <> ''", name="filename_not_blank"),
        sa.CheckConstraint(
            "sha256_checksum IS NULL OR sha256_checksum ~ '^[0-9a-f]{64}$'",
            name="sha256_hex",
        ),
        sa.CheckConstraint("file_size_bytes >= 0", name="size_non_negative"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_report_export_jobs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["report_id"],
            ["threat_reports.id"],
            name="fk_report_export_jobs_report_id_threat_reports",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["exported_by_user_id"],
            ["users.id"],
            name="fk_report_export_jobs_exported_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_report_export_jobs"),
    )
    op.create_index(
        "ix_report_export_jobs_report_exported",
        "report_export_jobs",
        ["report_id", "exported_at"],
    )
    _enable_org_rls("report_export_jobs")


def downgrade() -> None:
    _disable_org_rls("report_export_jobs")
    op.drop_index("ix_report_export_jobs_report_exported", table_name="report_export_jobs")
    op.drop_table("report_export_jobs")

    _disable_org_rls("report_versions")
    op.drop_index("uq_report_versions_report_ver", table_name="report_versions")
    op.drop_table("report_versions")

    _disable_org_rls("report_evidence_links")
    op.drop_index("ix_report_evidence_report_created", table_name="report_evidence_links")
    op.drop_index("uq_report_evidence_citation", table_name="report_evidence_links")
    op.drop_table("report_evidence_links")

    _disable_org_rls("threat_reports")
    op.drop_index("ix_threat_reports_context", table_name="threat_reports")
    op.drop_index("ix_threat_reports_template_key", table_name="threat_reports")
    op.drop_index("ix_threat_reports_org_status_updated", table_name="threat_reports")
    op.drop_index("uq_threat_reports_org_num_ver", table_name="threat_reports")
    op.drop_table("threat_reports")
