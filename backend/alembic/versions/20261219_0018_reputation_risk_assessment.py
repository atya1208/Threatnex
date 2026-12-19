"""m23 org-private IOC reputation results and explainable risk assessments with RLS

Revision ID: 20261219_0018
Revises: 20261219_0017
Create Date: 2026-12-19 16:10:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0018"
down_revision: str | Sequence[str] | None = "20261219_0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "ioc_reputation_results",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ioc_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recorded_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("provider", sa.String(length=40), nullable=False),
        sa.Column("verdict", sa.String(length=20), nullable=False),
        sa.Column("provider_score", sa.Integer(), nullable=True),
        sa.Column("confidence", sa.Integer(), server_default=sa.text("50"), nullable=False),
        sa.Column("source_reference_url", sa.Text(), nullable=True),
        sa.Column("evidence_summary", sa.Text(), nullable=True),
        sa.Column(
            "raw_signals",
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
        sa.Column(
            "checked_at",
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
            "provider IN ('internal_intel_sightings', 'certin_crossref', "
            "'enrichment_signals', 'public_blocklist_note', 'manual_provider_report')",
            name="provider_valid",
        ),
        sa.CheckConstraint(
            "verdict IN ('malicious', 'suspicious', 'benign', 'unknown', 'unavailable')",
            name="verdict_valid",
        ),
        sa.CheckConstraint(
            "provider_score IS NULL OR (provider_score >= 0 AND provider_score <= 100)",
            name="provider_score_range",
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_ioc_reputation_results_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"],
            ["iocs.id"],
            name="fk_ioc_reputation_results_ioc_id_iocs",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["recorded_by_user_id"],
            ["users.id"],
            name="fk_ioc_reputation_results_recorded_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ioc_reputation_results"),
    )
    op.create_index(
        "ix_ioc_rep_results_org_ioc_checked",
        "ioc_reputation_results",
        ["organization_id", "ioc_id", "checked_at"],
    )
    op.create_index(
        "ix_ioc_rep_results_ioc_prov_checked",
        "ioc_reputation_results",
        ["ioc_id", "provider", "checked_at"],
    )
    op.create_index("ix_ioc_rep_results_verdict", "ioc_reputation_results", ["verdict"])
    op.execute("ALTER TABLE ioc_reputation_results ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_reputation_results FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY ioc_reputation_results_tenant_isolation ON ioc_reputation_results "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )

    op.create_table(
        "ioc_risk_assessments",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ioc_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("assessed_by_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "assessment_version",
            sa.String(length=32),
            server_default=sa.text("'m23.1'"),
            nullable=False,
        ),
        sa.Column("risk_band", sa.String(length=16), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("data_completeness", sa.String(length=20), nullable=False),
        sa.Column(
            "epistemic_label",
            sa.String(length=32),
            server_default=sa.text("'hypothesis'"),
            nullable=False,
        ),
        sa.Column(
            "signals",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "limitations",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "missing_evidence_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("explanation_summary", sa.Text(), nullable=False),
        sa.Column(
            "assessed_at",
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
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "risk_band IN ('critical', 'high', 'medium', 'low', 'unknown')",
            name="risk_band_valid",
        ),
        sa.CheckConstraint(
            "(risk_band = 'unknown' AND risk_score IS NULL) OR "
            "(risk_band <> 'unknown' AND risk_score >= 0 AND risk_score <= 100)",
            name="risk_score_consistency",
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        sa.CheckConstraint(
            "data_completeness IN ('complete', 'partial', 'insufficient')",
            name="data_completeness_valid",
        ),
        sa.CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        sa.CheckConstraint("missing_evidence_count >= 0", name="missing_evidence_non_neg"),
        sa.CheckConstraint("btrim(explanation_summary) <> ''", name="explanation_not_blank"),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_ioc_risk_assessments_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["ioc_id"],
            ["iocs.id"],
            name="fk_ioc_risk_assessments_ioc_id_iocs",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["assessed_by_user_id"],
            ["users.id"],
            name="fk_ioc_risk_assessments_assessed_by_user_id_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ioc_risk_assessments"),
    )
    op.create_index(
        "ix_ioc_risk_assess_org_ioc_at",
        "ioc_risk_assessments",
        ["organization_id", "ioc_id", "assessed_at"],
    )
    op.create_index(
        "ix_ioc_risk_assess_org_band",
        "ioc_risk_assessments",
        ["organization_id", "risk_band"],
    )
    op.execute("ALTER TABLE ioc_risk_assessments ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_risk_assessments FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY ioc_risk_assessments_tenant_isolation ON ioc_risk_assessments "
        f"FOR ALL USING ({_TENANT_EXPR}) WITH CHECK ({_TENANT_EXPR})"
    )


def downgrade() -> None:
    op.execute(
        "DROP POLICY IF EXISTS ioc_risk_assessments_tenant_isolation ON ioc_risk_assessments"
    )
    op.execute("ALTER TABLE ioc_risk_assessments NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_risk_assessments DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_ioc_risk_assess_org_band", table_name="ioc_risk_assessments")
    op.drop_index("ix_ioc_risk_assess_org_ioc_at", table_name="ioc_risk_assessments")
    op.drop_table("ioc_risk_assessments")

    op.execute(
        "DROP POLICY IF EXISTS ioc_reputation_results_tenant_isolation ON ioc_reputation_results"
    )
    op.execute("ALTER TABLE ioc_reputation_results NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ioc_reputation_results DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_ioc_rep_results_verdict", table_name="ioc_reputation_results")
    op.drop_index("ix_ioc_rep_results_ioc_prov_checked", table_name="ioc_reputation_results")
    op.drop_index("ix_ioc_rep_results_org_ioc_checked", table_name="ioc_reputation_results")
    op.drop_table("ioc_reputation_results")
