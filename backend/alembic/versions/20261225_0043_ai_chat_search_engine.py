"""M38-M39 conversational CTI search engine: conversations, messages & FTS GIN indexes.

Revision ID: 20261225_0043
Revises: 20261225_0042
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261225_0043"
down_revision: str | Sequence[str] | None = "20261225_0042"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "ai_conversations",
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
            "owner_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column(
            "default_mode",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'intel_search'"),
        ),
        sa.Column(
            "visibility",
            sa.String(24),
            nullable=False,
            server_default=sa.text("'private'"),
        ),
        sa.Column(
            "is_saved_research",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "linked_hunt_case_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("hunt_cases.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint("btrim(title) <> ''", name="ck_ai_conversations_title_not_blank"),
        sa.CheckConstraint(
            "default_mode IN ('intel_search', 'ai_research', "
            "'ioc_investigation', 'general_knowledge')",
            name="ck_ai_conversations_mode_valid",
        ),
        sa.CheckConstraint(
            "visibility IN ('private', 'shared_users', 'shared_team', 'org_wide')",
            name="ck_ai_conversations_visibility_valid",
        ),
    )
    op.create_index(
        "ix_ai_conversations_org_owner",
        "ai_conversations",
        ["organization_id", "owner_user_id", "updated_at"],
    )
    op.execute("ALTER TABLE ai_conversations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_conversations FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY ai_conversations_tenant_isolation ON ai_conversations "
        f"USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )

    op.create_table(
        "ai_messages",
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
            "conversation_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("ai_conversations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("mode", sa.String(32), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column(
            "citations_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "observed_vs_inferred_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "extracted_iocs_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("provider_used", sa.String(64), nullable=True),
        sa.Column(
            "is_offline_fallback",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "model_knowledge_only",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "ai_run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("ai_assistant_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "role IN ('user', 'assistant', 'system')",
            name="ck_ai_messages_role_valid",
        ),
        sa.CheckConstraint(
            "mode IN ('intel_search', 'ai_research', 'ioc_investigation', 'general_knowledge')",
            name="ck_ai_messages_mode_valid",
        ),
    )
    op.create_index(
        "ix_ai_messages_conv_created",
        "ai_messages",
        ["conversation_id", "created_at"],
    )
    op.execute("ALTER TABLE ai_messages ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_messages FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY ai_messages_tenant_isolation ON ai_messages "
        f"USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )

    # 5 lightweight expression GIN FTS indexes (zero duplicated text columns).
    op.execute(
        "CREATE INDEX ix_threat_actors_fts ON threat_actors USING gin ("
        "to_tsvector('english', coalesce(name, '') || ' ' || coalesce(description, '')))"
    )
    op.execute(
        "CREATE INDEX ix_malware_families_fts ON malware_families USING gin ("
        "to_tsvector('english', coalesce(name, '') || ' ' || coalesce(description, '')))"
    )
    op.execute(
        "CREATE INDEX ix_campaigns_fts ON campaigns USING gin ("
        "to_tsvector('english', coalesce(name, '') || ' ' || "
        "coalesce(description, '') || ' ' || coalesce(objective, '')))"
    )
    op.execute(
        "CREATE INDEX ix_vulnerabilities_fts ON vulnerabilities USING gin ("
        "to_tsvector('english', coalesce(cve_id, '') || ' ' || "
        "coalesce(title, '') || ' ' || coalesce(description, '')))"
    )
    op.execute(
        "CREATE INDEX ix_mitre_techniques_fts ON mitre_techniques USING gin ("
        "to_tsvector('english', coalesce(technique_id, '') || ' ' || "
        "coalesce(name, '') || ' ' || coalesce(description, '')))"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_mitre_techniques_fts")
    op.execute("DROP INDEX IF EXISTS ix_vulnerabilities_fts")
    op.execute("DROP INDEX IF EXISTS ix_campaigns_fts")
    op.execute("DROP INDEX IF EXISTS ix_malware_families_fts")
    op.execute("DROP INDEX IF EXISTS ix_threat_actors_fts")

    op.execute("DROP POLICY IF EXISTS ai_messages_tenant_isolation ON ai_messages")
    op.drop_index("ix_ai_messages_conv_created", table_name="ai_messages")
    op.drop_table("ai_messages")

    op.execute("DROP POLICY IF EXISTS ai_conversations_tenant_isolation ON ai_conversations")
    op.drop_index("ix_ai_conversations_org_owner", table_name="ai_conversations")
    op.drop_table("ai_conversations")
