"""m24 threat actor intelligence profiles and attribution evidence with hybrid RLS

Revision ID: 20261219_0019
Revises: 20261219_0018
Create Date: 2026-12-19 16:15:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0019"
down_revision: str | Sequence[str] | None = "20261219_0018"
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
        "threat_actors",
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
            "actor_type",
            sa.String(length=24),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column(
            "sophistication",
            sa.String(length=24),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column(
            "primary_motivation",
            sa.String(length=24),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("suspected_origin", sa.String(length=120), nullable=True),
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
            "mitre_techniques",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "activity_status",
            sa.String(length=24),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "attribution_confidence",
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
            "actor_type IN ('nation_state', 'cybercrime', 'hacktivist', 'insider', 'unknown')",
            name="actor_type_valid",
        ),
        sa.CheckConstraint(
            "sophistication IN ('none', 'minimal', 'intermediate', 'advanced', "
            "'expert', 'strategic', 'unknown')",
            name="sophistication_valid",
        ),
        sa.CheckConstraint(
            "primary_motivation IN ('espionage', 'financial', 'sabotage', "
            "'ideology', 'notoriety', 'unknown')",
            name="motivation_valid",
        ),
        sa.CheckConstraint(
            "activity_status IN ('active', 'dormant', 'historic', 'unknown')",
            name="activity_status_valid",
        ),
        sa.CheckConstraint(
            "attribution_confidence >= 0 AND attribution_confidence <= 100",
            name="attr_confidence_range",
        ),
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
            name="fk_threat_actors_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_threat_actors_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_threat_actors"),
    )
    op.create_index(
        "uq_threat_actors_shared_slug",
        "threat_actors",
        ["slug"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NULL"),
    )
    op.create_index(
        "uq_threat_actors_org_slug",
        "threat_actors",
        ["organization_id", "slug"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )
    op.create_index("ix_threat_actors_actor_type", "threat_actors", ["actor_type"])
    op.create_index("ix_threat_actors_activity_status", "threat_actors", ["activity_status"])
    op.create_index("ix_threat_actors_motivation", "threat_actors", ["primary_motivation"])
    op.create_index(
        "ix_threat_actors_org_updated_at",
        "threat_actors",
        ["organization_id", "updated_at"],
    )
    op.execute("ALTER TABLE threat_actors ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE threat_actors FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY threat_actors_read ON threat_actors FOR SELECT USING ({_READ_EXPR})")
    op.execute(
        f"CREATE POLICY threat_actors_insert ON threat_actors FOR INSERT WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        "CREATE POLICY threat_actors_update ON threat_actors "
        f"FOR UPDATE USING ({_WRITE_EXPR}) WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        f"CREATE POLICY threat_actors_delete ON threat_actors FOR DELETE USING ({_WRITE_EXPR})"
    )

    op.create_table(
        "threat_actor_evidence",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("evidence_type", sa.String(length=24), nullable=False),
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
            "evidence_type IN ('ioc_link', 'intel_item', 'certin_advisory', "
            "'external_report', 'analyst_note')",
            name="evidence_type_valid",
        ),
        sa.CheckConstraint(
            "(evidence_type = 'ioc_link' AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL) OR "
            "(evidence_type = 'intel_item' AND ioc_id IS NULL "
            "AND certin_advisory_id IS NULL) OR "
            "(evidence_type = 'certin_advisory' AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL) OR "
            "(evidence_type IN ('external_report', 'analyst_note') AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL)",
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
            name="fk_threat_actor_evidence_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["actor_id"],
            ["threat_actors.id"],
            name="fk_threat_actor_evidence_actor_id_threat_actors",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_threat_actor_evidence_created_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"],
            ["iocs.id"],
            name="fk_threat_actor_evidence_ioc_id_iocs",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["intelligence_item_id"],
            ["intelligence_items.id"],
            name="fk_threat_actor_evidence_intelligence_item_id_intel_items",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["certin_advisory_id"],
            ["certin_advisories.id"],
            name="fk_threat_actor_evidence_certin_advisory_id_certin",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_threat_actor_evidence"),
    )
    op.create_index(
        "ix_threat_actor_ev_actor_created",
        "threat_actor_evidence",
        ["actor_id", "created_at"],
    )
    op.create_index("ix_threat_actor_ev_ioc_id", "threat_actor_evidence", ["ioc_id"])
    op.create_index(
        "ix_threat_actor_ev_intel_id",
        "threat_actor_evidence",
        ["intelligence_item_id"],
    )
    op.create_index(
        "ix_threat_actor_ev_certin_id",
        "threat_actor_evidence",
        ["certin_advisory_id"],
    )
    op.execute("ALTER TABLE threat_actor_evidence ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE threat_actor_evidence FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY threat_actor_evidence_read ON threat_actor_evidence "
        f"FOR SELECT USING ({_READ_EXPR})"
    )
    op.execute(
        "CREATE POLICY threat_actor_evidence_insert ON threat_actor_evidence "
        f"FOR INSERT WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        "CREATE POLICY threat_actor_evidence_update ON threat_actor_evidence "
        f"FOR UPDATE USING ({_WRITE_EXPR}) WITH CHECK ({_WRITE_EXPR})"
    )
    op.execute(
        "CREATE POLICY threat_actor_evidence_delete ON threat_actor_evidence "
        f"FOR DELETE USING ({_WRITE_EXPR})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS threat_actor_evidence_delete ON threat_actor_evidence")
    op.execute("DROP POLICY IF EXISTS threat_actor_evidence_update ON threat_actor_evidence")
    op.execute("DROP POLICY IF EXISTS threat_actor_evidence_insert ON threat_actor_evidence")
    op.execute("DROP POLICY IF EXISTS threat_actor_evidence_read ON threat_actor_evidence")
    op.execute("ALTER TABLE threat_actor_evidence NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE threat_actor_evidence DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_threat_actor_ev_certin_id", table_name="threat_actor_evidence")
    op.drop_index("ix_threat_actor_ev_intel_id", table_name="threat_actor_evidence")
    op.drop_index("ix_threat_actor_ev_ioc_id", table_name="threat_actor_evidence")
    op.drop_index("ix_threat_actor_ev_actor_created", table_name="threat_actor_evidence")
    op.drop_table("threat_actor_evidence")

    op.execute("DROP POLICY IF EXISTS threat_actors_delete ON threat_actors")
    op.execute("DROP POLICY IF EXISTS threat_actors_update ON threat_actors")
    op.execute("DROP POLICY IF EXISTS threat_actors_insert ON threat_actors")
    op.execute("DROP POLICY IF EXISTS threat_actors_read ON threat_actors")
    op.execute("ALTER TABLE threat_actors NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE threat_actors DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_threat_actors_org_updated_at", table_name="threat_actors")
    op.drop_index("ix_threat_actors_motivation", table_name="threat_actors")
    op.drop_index("ix_threat_actors_activity_status", table_name="threat_actors")
    op.drop_index("ix_threat_actors_actor_type", table_name="threat_actors")
    op.drop_index("uq_threat_actors_org_slug", table_name="threat_actors")
    op.drop_index("uq_threat_actors_shared_slug", table_name="threat_actors")
    op.drop_table("threat_actors")
