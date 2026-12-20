"""p5 provider adapter registry, EPSS/KEV fields, and source metadata with org-private RLS

Revision ID: 20261219_0027
Revises: 20261219_0026
Create Date: 2026-12-19 15:50:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0027"
down_revision: str | Sequence[str] | None = "20261219_0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = (
    "organization_id IS NOT NULL "
    "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
)


def _enable_org_rls(table: str, policy_name: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY {policy_name} ON {table} "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def _disable_org_rls(table: str, policy_name: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS {policy_name} ON {table}")
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def upgrade() -> None:
    # 1. Extend intelligence_sources (preserve existing hybrid RLS & 4 policies)
    op.add_column("intelligence_sources", sa.Column("adapter_key", sa.String(64), nullable=True))
    op.add_column(
        "intelligence_sources",
        sa.Column("auth_mode", sa.String(24), server_default=sa.text("'none'"), nullable=False),
    )
    op.add_column(
        "intelligence_sources",
        sa.Column("secret_env_var_name", sa.String(128), nullable=True),
    )
    op.add_column("intelligence_sources", sa.Column("terms_url", sa.Text(), nullable=True))
    op.add_column(
        "intelligence_sources",
        sa.Column("attribution_notice", sa.String(240), nullable=True),
    )
    op.add_column(
        "intelligence_sources",
        sa.Column("quota_per_minute", sa.Integer(), nullable=True),
    )
    op.add_column(
        "intelligence_sources",
        sa.Column("quota_per_day", sa.Integer(), nullable=True),
    )
    op.add_column(
        "intelligence_sources",
        sa.Column(
            "privacy_classification",
            sa.String(32),
            server_default=sa.text("'public_feed'"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_sources",
        sa.Column(
            "last_health_status",
            sa.String(24),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_sources",
        sa.Column("last_health_checked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        "auth_mode_valid",
        "intelligence_sources",
        "auth_mode IN ('none', 'api_key_env', 'bearer_env', 'basic_env')",
    )
    op.create_check_constraint(
        "env_var_format",
        "intelligence_sources",
        "secret_env_var_name IS NULL OR secret_env_var_name ~ '^[A-Z][A-Z0-9_]{2,63}$'",
    )
    op.create_check_constraint(
        "quota_min_pos",
        "intelligence_sources",
        "quota_per_minute IS NULL OR quota_per_minute > 0",
    )
    op.create_check_constraint(
        "quota_day_pos",
        "intelligence_sources",
        "quota_per_day IS NULL OR quota_per_day > 0",
    )
    op.create_check_constraint(
        "privacy_valid",
        "intelligence_sources",
        "privacy_classification IN "
        "('public_feed', 'public_lookup', 'restricted_internal', 'commercial_external')",
    )
    op.create_check_constraint(
        "health_valid",
        "intelligence_sources",
        "last_health_status IN "
        "('healthy', 'degraded', 'rate_limited', 'unavailable', 'disabled', 'unknown')",
    )

    # 2. Extend vulnerabilities with EPSS context fields (preserve hybrid RLS & 4 policies)
    op.add_column("vulnerabilities", sa.Column("epss_score", sa.Float(), nullable=True))
    op.add_column("vulnerabilities", sa.Column("epss_percentile", sa.Float(), nullable=True))
    op.add_column(
        "vulnerabilities",
        sa.Column("epss_date", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "vulnerabilities",
        sa.Column("epss_updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        "epss_score_range",
        "vulnerabilities",
        "epss_score IS NULL OR (epss_score >= 0.0 AND epss_score <= 1.0)",
    )
    op.create_check_constraint(
        "epss_pct_range",
        "vulnerabilities",
        "epss_percentile IS NULL OR (epss_percentile >= 0.0 AND epss_percentile <= 1.0)",
    )

    # 3. Relax ioc_enrichment_records constraints to formalize P5 adapter contract
    op.drop_constraint("provider_valid", "ioc_enrichment_records", type_="check")
    op.drop_constraint("status_valid", "ioc_enrichment_records", type_="check")
    op.create_check_constraint(
        "provider_valid",
        "ioc_enrichment_records",
        "provider ~ '^[a-z][a-z0-9_]{1,47}$'",
    )
    op.create_check_constraint(
        "status_valid",
        "ioc_enrichment_records",
        "status IN ('ok', 'no_data', 'unsupported', 'timeout', 'rate_limited', "
        "'quota_exhausted', 'provider_error', 'partial', 'error', 'ssrf_blocked')",
    )

    # 4. Create strictly org-private enrichment_provider_configs
    op.create_table(
        "enrichment_provider_configs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("adapter_key", sa.String(length=64), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("category", sa.String(length=24), nullable=False),
        sa.Column("official_endpoint", sa.Text(), nullable=False),
        sa.Column(
            "capabilities",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "supported_types",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "auth_mode",
            sa.String(length=24),
            server_default=sa.text("'none'"),
            nullable=False,
        ),
        sa.Column("secret_env_var_name", sa.String(length=128), nullable=True),
        sa.Column(
            "is_enabled",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "timeout_seconds",
            sa.Integer(),
            server_default=sa.text("8"),
            nullable=False,
        ),
        sa.Column(
            "max_retries",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column("quota_per_minute", sa.Integer(), nullable=True),
        sa.Column("quota_per_day", sa.Integer(), nullable=True),
        sa.Column(
            "daily_requests_used",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("quota_window_date", sa.String(length=10), nullable=True),
        sa.Column("attribution_notice", sa.String(length=240), nullable=True),
        sa.Column("terms_url", sa.Text(), nullable=True),
        sa.Column(
            "privacy_classification",
            sa.String(length=32),
            server_default=sa.text("'public_lookup'"),
            nullable=False,
        ),
        sa.Column(
            "requires_analyst_confirmation_for_confidential",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column("opsec_notes", sa.Text(), nullable=True),
        sa.Column("limitations", sa.Text(), nullable=True),
        sa.Column(
            "last_health_status",
            sa.String(length=24),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("last_health_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_summary", sa.String(length=240), nullable=True),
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
            "adapter_key ~ '^[a-z][a-z0-9_]{1,63}$'",
            name="adapter_key_slug",
        ),
        sa.CheckConstraint("btrim(display_name) <> ''", name="display_not_blank"),
        sa.CheckConstraint(
            "category IN ('enrichment', 'reputation', 'vulnerability', 'threat_feed', 'sandbox')",
            name="category_valid",
        ),
        sa.CheckConstraint("btrim(official_endpoint) <> ''", name="endpoint_not_blank"),
        sa.CheckConstraint(
            "auth_mode IN ('none', 'api_key_env', 'bearer_env', 'basic_env')",
            name="auth_mode_valid",
        ),
        sa.CheckConstraint(
            "secret_env_var_name IS NULL OR secret_env_var_name ~ '^[A-Z][A-Z0-9_]{2,63}$'",
            name="env_var_format",
        ),
        sa.CheckConstraint("timeout_seconds >= 1 AND timeout_seconds <= 30", name="timeout_range"),
        sa.CheckConstraint("max_retries >= 0 AND max_retries <= 3", name="retries_range"),
        sa.CheckConstraint(
            "quota_per_minute IS NULL OR quota_per_minute > 0", name="quota_min_pos"
        ),
        sa.CheckConstraint("quota_per_day IS NULL OR quota_per_day > 0", name="quota_day_pos"),
        sa.CheckConstraint("daily_requests_used >= 0", name="daily_used_nonneg"),
        sa.CheckConstraint(
            "privacy_classification IN "
            "('public_lookup', 'restricted_internal', 'commercial_external')",
            name="privacy_valid",
        ),
        sa.CheckConstraint(
            "last_health_status IN "
            "('healthy', 'degraded', 'rate_limited', 'unavailable', 'disabled', 'unknown')",
            name="health_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_enrichment_provider_configs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_user_id"],
            ["users.id"],
            name="fk_enrichment_provider_configs_updated_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_enrichment_provider_configs"),
    )
    op.create_index(
        "uq_enrich_provider_org_key",
        "enrichment_provider_configs",
        ["organization_id", "adapter_key"],
        unique=True,
    )
    op.create_index(
        "ix_enrich_provider_org_enabled_cat",
        "enrichment_provider_configs",
        ["organization_id", "is_enabled", "category"],
    )
    _enable_org_rls(
        "enrichment_provider_configs",
        "enrichment_provider_configs_tenant_isolation",
    )


def downgrade() -> None:
    _disable_org_rls(
        "enrichment_provider_configs",
        "enrichment_provider_configs_tenant_isolation",
    )
    op.drop_index("ix_enrich_provider_org_enabled_cat", table_name="enrichment_provider_configs")
    op.drop_index("uq_enrich_provider_org_key", table_name="enrichment_provider_configs")
    op.drop_table("enrichment_provider_configs")

    op.drop_constraint("status_valid", "ioc_enrichment_records", type_="check")
    op.drop_constraint("provider_valid", "ioc_enrichment_records", type_="check")
    op.create_check_constraint(
        "provider_valid",
        "ioc_enrichment_records",
        "provider IN ('dns_doh', 'reverse_dns', 'rdap', 'asn_geo_cymru', 'tls_ct_crtsh')",
    )
    op.create_check_constraint(
        "status_valid",
        "ioc_enrichment_records",
        "status IN ('ok', 'no_data', 'unsupported', 'timeout', "
        "'rate_limited', 'error', 'ssrf_blocked')",
    )

    op.drop_constraint("epss_pct_range", "vulnerabilities", type_="check")
    op.drop_constraint("epss_score_range", "vulnerabilities", type_="check")
    op.drop_column("vulnerabilities", "epss_updated_at")
    op.drop_column("vulnerabilities", "epss_date")
    op.drop_column("vulnerabilities", "epss_percentile")
    op.drop_column("vulnerabilities", "epss_score")

    op.drop_constraint("health_valid", "intelligence_sources", type_="check")
    op.drop_constraint("privacy_valid", "intelligence_sources", type_="check")
    op.drop_constraint("quota_day_pos", "intelligence_sources", type_="check")
    op.drop_constraint("quota_min_pos", "intelligence_sources", type_="check")
    op.drop_constraint("env_var_format", "intelligence_sources", type_="check")
    op.drop_constraint("auth_mode_valid", "intelligence_sources", type_="check")
    op.drop_column("intelligence_sources", "last_health_checked_at")
    op.drop_column("intelligence_sources", "last_health_status")
    op.drop_column("intelligence_sources", "privacy_classification")
    op.drop_column("intelligence_sources", "quota_per_day")
    op.drop_column("intelligence_sources", "quota_per_minute")
    op.drop_column("intelligence_sources", "attribution_notice")
    op.drop_column("intelligence_sources", "terms_url")
    op.drop_column("intelligence_sources", "secret_env_var_name")
    op.drop_column("intelligence_sources", "auth_mode")
    op.drop_column("intelligence_sources", "adapter_key")
