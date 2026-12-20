"""m22 org-private IOC enrichment records and runs tables with strict tenant RLS

Revision ID: 20261219_0017
Revises: 20261219_0016
Create Date: 2026-12-19 16:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0017"
down_revision: str | Sequence[str] | None = "20261219_0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "ioc_enrichment_records",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ioc_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("triggered_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("lookup_target", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column(
            "normalized_data",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("limitations", sa.Text(), nullable=True),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'source_claim'"),
            nullable=False,
        ),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "queried_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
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
            "provider IN ('dns_doh', 'reverse_dns', 'rdap', 'asn_geo_cymru', 'tls_ct_crtsh')",
            name="provider_valid",
        ),
        sa.CheckConstraint("btrim(lookup_target) <> ''", name="lookup_target_not_blank"),
        sa.CheckConstraint(
            "status IN ('ok', 'no_data', 'unsupported', 'timeout', "
            "'rate_limited', 'error', 'ssrf_blocked')",
            name="status_valid",
        ),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_ioc_enrichment_records_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"],
            ["iocs.id"],
            name="fk_ioc_enrichment_records_ioc_id_iocs",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["triggered_by_user_id"],
            ["users.id"],
            name="fk_ioc_enrichment_records_triggered_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ioc_enrichment_records"),
    )
    op.create_index(
        "ix_ioc_enrich_records_org_ioc_queried",
        "ioc_enrichment_records",
        ["organization_id", "ioc_id", "queried_at"],
    )
    op.create_index(
        "ix_ioc_enrich_records_ioc_prov_queried",
        "ioc_enrichment_records",
        ["ioc_id", "provider", "queried_at"],
    )
    op.create_index("ix_ioc_enrich_records_status", "ioc_enrichment_records", ["status"])
    op.execute("ALTER TABLE ioc_enrichment_records ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_enrichment_records FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY ioc_enrichment_records_tenant_isolation ON ioc_enrichment_records "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )

    op.create_table(
        "ioc_enrichment_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ioc_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("triggered_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "providers_requested",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("succeeded_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("no_data_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("unsupported_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("failed_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("duration_ms", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('ok', 'partial', 'unavailable', 'error')",
            name="status_valid",
        ),
        sa.CheckConstraint("succeeded_count >= 0", name="succeeded_count_non_negative"),
        sa.CheckConstraint("no_data_count >= 0", name="no_data_count_non_negative"),
        sa.CheckConstraint("unsupported_count >= 0", name="unsupported_count_non_negative"),
        sa.CheckConstraint("failed_count >= 0", name="failed_count_non_negative"),
        sa.CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_ioc_enrichment_runs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"],
            ["iocs.id"],
            name="fk_ioc_enrichment_runs_ioc_id_iocs",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["triggered_by_user_id"],
            ["users.id"],
            name="fk_ioc_enrichment_runs_triggered_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ioc_enrichment_runs"),
    )
    op.create_index(
        "ix_ioc_enrich_runs_org_started",
        "ioc_enrichment_runs",
        ["organization_id", "started_at"],
    )
    op.create_index(
        "ix_ioc_enrich_runs_ioc_started",
        "ioc_enrichment_runs",
        ["ioc_id", "started_at"],
    )
    op.execute("ALTER TABLE ioc_enrichment_runs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_enrichment_runs FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY ioc_enrichment_runs_tenant_isolation ON ioc_enrichment_runs "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS ioc_enrichment_runs_tenant_isolation ON ioc_enrichment_runs")
    op.execute("ALTER TABLE ioc_enrichment_runs NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_enrichment_runs DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_ioc_enrich_runs_ioc_started", table_name="ioc_enrichment_runs")
    op.drop_index("ix_ioc_enrich_runs_org_started", table_name="ioc_enrichment_runs")
    op.drop_table("ioc_enrichment_runs")

    op.execute(
        "DROP POLICY IF EXISTS ioc_enrichment_records_tenant_isolation ON ioc_enrichment_records"
    )
    op.execute("ALTER TABLE ioc_enrichment_records NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_enrichment_records DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_ioc_enrich_records_status", table_name="ioc_enrichment_records")
    op.drop_index("ix_ioc_enrich_records_ioc_prov_queried", table_name="ioc_enrichment_records")
    op.drop_index("ix_ioc_enrich_records_org_ioc_queried", table_name="ioc_enrichment_records")
    op.drop_table("ioc_enrichment_records")
