"""m38 m39 ai research assistant and local ai integration with org-private RLS

Revision ID: 20261219_0030
Revises: 20261219_0029
Create Date: 2026-12-19 17:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0030"
down_revision: str | Sequence[str] | None = "20261219_0029"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def _enable_tenant_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY {table}_tenant_isolation ON {table} "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def _disable_tenant_rls(table: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table}")
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")


def upgrade() -> None:
    # 1. ai_provider_configs (strictly org-private RLS)
    op.create_table(
        "ai_provider_configs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provider_key", sa.String(length=64), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("execution_mode", sa.String(length=24), nullable=False),
        sa.Column("base_url", sa.Text(), nullable=True),
        sa.Column("default_model", sa.String(length=128), nullable=True),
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
            "is_default",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "timeout_seconds",
            sa.Integer(),
            server_default=sa.text("25"),
            nullable=False,
        ),
        sa.Column(
            "max_input_chars",
            sa.Integer(),
            server_default=sa.text("8000"),
            nullable=False,
        ),
        sa.Column(
            "max_output_tokens",
            sa.Integer(),
            server_default=sa.text("512"),
            nullable=False,
        ),
        sa.Column(
            "allow_confidential_tlp",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("privacy_notice", sa.Text(), nullable=True),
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
            "provider_key IN ('offline_deterministic', 'ollama_local', "
            "'openai_compatible_local', 'external_openai_compatible')",
            name="provider_key_valid",
        ),
        sa.CheckConstraint("btrim(display_name) <> ''", name="display_name_not_blank"),
        sa.CheckConstraint(
            "execution_mode IN ('offline_local', 'local_loopback', 'external_api')",
            name="exec_mode_valid",
        ),
        sa.CheckConstraint("auth_mode IN ('none', 'bearer_env')", name="auth_mode_valid"),
        sa.CheckConstraint(
            "secret_env_var_name IS NULL OR secret_env_var_name ~ '^[A-Z][A-Z0-9_]{2,63}$'",
            name="env_var_format",
        ),
        sa.CheckConstraint(
            "timeout_seconds >= 1 AND timeout_seconds <= 120",
            name="timeout_range",
        ),
        sa.CheckConstraint(
            "max_input_chars >= 500 AND max_input_chars <= 32000",
            name="max_input_range",
        ),
        sa.CheckConstraint(
            "max_output_tokens >= 64 AND max_output_tokens <= 4096",
            name="max_output_range",
        ),
        sa.CheckConstraint(
            "last_health_status IN ('healthy', 'unavailable', 'disabled', "
            "'misconfigured', 'unknown')",
            name="health_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_ai_provider_configs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_user_id"],
            ["users.id"],
            name="fk_ai_provider_configs_updated_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ai_provider_configs"),
    )
    op.create_index(
        "uq_ai_provider_org_key",
        "ai_provider_configs",
        ["organization_id", "provider_key"],
        unique=True,
    )
    op.create_index(
        "ix_ai_provider_org_enabled",
        "ai_provider_configs",
        ["organization_id", "is_enabled"],
    )
    _enable_tenant_rls("ai_provider_configs")

    # 2. ai_assistant_runs (strictly org-private RLS)
    op.create_table(
        "ai_assistant_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("requested_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("task_type", sa.String(length=40), nullable=False),
        sa.Column("provider_key", sa.String(length=64), nullable=False),
        sa.Column("execution_mode", sa.String(length=24), nullable=False),
        sa.Column("model_used", sa.String(length=128), nullable=True),
        sa.Column(
            "source_entity_type",
            sa.String(length=32),
            server_default=sa.text("'none'"),
            nullable=False,
        ),
        sa.Column("source_entity_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "source_citations",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "input_classification",
            sa.String(length=24),
            server_default=sa.text("'tlp_amber'"),
            nullable=False,
        ),
        sa.Column("input_sha256", sa.String(length=64), nullable=False),
        sa.Column("input_preview", sa.String(length=500), nullable=True),
        sa.Column(
            "input_char_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "external_data_confirmed",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("output_text", sa.Text(), nullable=True),
        sa.Column(
            "structured_output",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'hypothesis'"),
            nullable=False,
        ),
        sa.Column(
            "is_ai_generated",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "review_status",
            sa.String(length=32),
            server_default=sa.text("'draft_unreviewed'"),
            nullable=False,
        ),
        sa.Column("reviewed_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("review_notes", sa.Text(), nullable=True),
        sa.Column(
            "duration_ms",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("error_message", sa.String(length=240), nullable=True),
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
            "task_type IN ('explain_context', 'summarize_intel', 'extract_iocs', "
            "'draft_attack_mapping', 'draft_report_section')",
            name="task_type_valid",
        ),
        sa.CheckConstraint(
            "execution_mode IN ('offline_local', 'local_loopback', 'external_api')",
            name="exec_mode_valid",
        ),
        sa.CheckConstraint(
            "source_entity_type IN ('none', 'intel_item', 'certin_advisory', 'ioc', "
            "'threat_actor', 'malware', 'campaign', 'vulnerability', 'hunt_case', 'report')",
            name="source_entity_valid",
        ),
        sa.CheckConstraint(
            "input_classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="tlp_valid",
        ),
        sa.CheckConstraint("input_sha256 ~ '^[0-9a-f]{64}$'", name="input_sha256_hex"),
        sa.CheckConstraint("input_char_count >= 0", name="input_chars_nn"),
        sa.CheckConstraint(
            "status IN ('completed', 'fallback_offline', 'unavailable', 'disabled', "
            "'privacy_blocked', 'error')",
            name="status_valid",
        ),
        sa.CheckConstraint(
            "epistemic_label IN ('hypothesis', 'analyst_assessment')",
            name="epistemic_valid",
        ),
        sa.CheckConstraint(
            "review_status IN ('draft_unreviewed', 'accepted_as_assessment', 'rejected')",
            name="review_status_valid",
        ),
        sa.CheckConstraint("duration_ms >= 0", name="duration_ms_nn"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_ai_assistant_runs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"],
            ["users.id"],
            name="fk_ai_assistant_runs_requested_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by_user_id"],
            ["users.id"],
            name="fk_ai_assistant_runs_reviewed_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ai_assistant_runs"),
    )
    op.create_index(
        "ix_ai_runs_org_created",
        "ai_assistant_runs",
        ["organization_id", "created_at"],
    )
    op.create_index(
        "ix_ai_runs_org_review",
        "ai_assistant_runs",
        ["organization_id", "review_status"],
    )
    op.create_index(
        "ix_ai_runs_source_entity",
        "ai_assistant_runs",
        ["source_entity_type", "source_entity_id"],
    )
    _enable_tenant_rls("ai_assistant_runs")


def downgrade() -> None:
    _disable_tenant_rls("ai_assistant_runs")
    op.drop_index("ix_ai_runs_source_entity", table_name="ai_assistant_runs")
    op.drop_index("ix_ai_runs_org_review", table_name="ai_assistant_runs")
    op.drop_index("ix_ai_runs_org_created", table_name="ai_assistant_runs")
    op.drop_table("ai_assistant_runs")

    _disable_tenant_rls("ai_provider_configs")
    op.drop_index("ix_ai_provider_org_enabled", table_name="ai_provider_configs")
    op.drop_index("uq_ai_provider_org_key", table_name="ai_provider_configs")
    op.drop_table("ai_provider_configs")
