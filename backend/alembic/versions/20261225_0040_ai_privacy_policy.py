"""v1.2.2 — AI Privacy Policy (local_only_mode & TLP:AMBER external gate).

Additive linear migration on top of 20261225_0039.
Creates strictly org-private `ai_privacy_policies` table with FORCE ROW LEVEL SECURITY.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261225_0040"
down_revision: str | None = "20261225_0039"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ai_privacy_policies",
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
            "local_only_mode",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "allow_amber_external",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "updated_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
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
    )
    op.create_unique_constraint(
        "uq_ai_privacy_policies_org",
        "ai_privacy_policies",
        ["organization_id"],
    )
    op.execute("ALTER TABLE ai_privacy_policies ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_privacy_policies FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY ai_privacy_policies_tenant_isolation ON ai_privacy_policies FOR ALL "
        "USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid) "
        "WITH CHECK ("
        "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS ai_privacy_policies_tenant_isolation ON ai_privacy_policies")
    op.drop_constraint("uq_ai_privacy_policies_org", "ai_privacy_policies", type_="unique")
    op.drop_table("ai_privacy_policies")
