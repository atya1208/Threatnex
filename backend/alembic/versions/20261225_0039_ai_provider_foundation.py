"""v1.2.1 AI Provider Foundation: ai_model_registry + run telemetry columns.

Revision ID: 20261225_0039
Revises: 20261225_0038
Create Date: 2026-12-25 19:00:00+05:30
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "20261225_0039"
down_revision = "20261225_0038"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_model_registry",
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
        sa.Column("provider_type", sa.String(length=32), nullable=False),
        sa.Column("model_name", sa.String(length=128), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=True),
        sa.Column("license_name", sa.String(length=64), nullable=True),
        sa.Column("quantization", sa.String(length=32), nullable=True),
        sa.Column("is_local", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("notes", sa.Text(), nullable=True),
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
            "provider_type IN ('offline_deterministic', 'ollama_local', "
            "'llamacpp_local', 'openai_compatible_local', 'external')",
            name="ck_ai_model_registry_provider_type",
        ),
        sa.CheckConstraint(
            "btrim(model_name) <> ''",
            name="ck_ai_model_registry_model_name_not_blank",
        ),
    )
    op.create_index(
        "uq_ai_model_registry_org_provider_model",
        "ai_model_registry",
        ["organization_id", "provider_type", "model_name"],
        unique=True,
    )
    op.create_index(
        "ix_ai_model_registry_org_enabled",
        "ai_model_registry",
        ["organization_id", "enabled"],
    )

    # Enable & Force fail-closed tenant RLS
    op.execute("ALTER TABLE ai_model_registry ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_model_registry FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY ai_model_registry_tenant_isolation ON ai_model_registry FOR ALL "
        "USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid) "
        "WITH CHECK ("
        "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)"
    )

    # Additive nullable telemetry columns on ai_assistant_runs (zero changes to 0030)
    op.add_column(
        "ai_assistant_runs",
        sa.Column("prompt_version", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "ai_assistant_runs",
        sa.Column("latency_ms", sa.Integer(), nullable=True),
    )
    op.add_column(
        "ai_assistant_runs",
        sa.Column("token_usage_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "ai_assistant_runs",
        sa.Column("fallback_reason", sa.String(length=240), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("ai_assistant_runs", "fallback_reason")
    op.drop_column("ai_assistant_runs", "token_usage_json")
    op.drop_column("ai_assistant_runs", "latency_ms")
    op.drop_column("ai_assistant_runs", "prompt_version")

    op.execute("DROP POLICY IF EXISTS ai_model_registry_tenant_isolation ON ai_model_registry")
    op.execute("ALTER TABLE ai_model_registry NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_model_registry DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_ai_model_registry_org_enabled", table_name="ai_model_registry")
    op.drop_index(
        "uq_ai_model_registry_org_provider_model",
        table_name="ai_model_registry",
    )
    op.drop_table("ai_model_registry")
