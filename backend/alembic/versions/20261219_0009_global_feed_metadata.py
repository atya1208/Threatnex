"""m14 global intelligence feed metadata columns on intelligence_items

Revision ID: 20261219_0009
Revises: 20261219_0008
Create Date: 2026-12-19 07:02:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0009"
down_revision: str | Sequence[str] | None = "20261219_0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "intelligence_items",
        sa.Column(
            "region",
            sa.String(length=64),
            server_default=sa.text("'global'"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_items",
        sa.Column(
            "category",
            sa.String(length=32),
            server_default=sa.text("'news'"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_items",
        sa.Column(
            "threat_type",
            sa.String(length=32),
            server_default=sa.text("'general'"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_items",
        sa.Column(
            "severity_hint",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_items",
        sa.Column(
            "cve_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column(
        "intelligence_items",
        sa.Column(
            "triage_status",
            sa.String(length=24),
            server_default=sa.text("'new'"),
            nullable=False,
        ),
    )

    op.create_check_constraint(
        "region_not_blank",
        "intelligence_items",
        "btrim(region) <> ''",
    )
    op.create_check_constraint(
        "category_valid",
        "intelligence_items",
        "category IN ('cert_advisory', 'news', 'vulnerability', 'threat_research', 'ioc_feed')",
    )
    op.create_check_constraint(
        "threat_type_valid",
        "intelligence_items",
        "threat_type IN "
        "('apt', 'ransomware', 'vulnerability', 'phishing', "
        "'malware', 'supply_chain', 'advisory', 'general')",
    )
    op.create_check_constraint(
        "severity_hint_valid",
        "intelligence_items",
        "severity_hint IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
    )
    op.create_check_constraint(
        "triage_status_valid",
        "intelligence_items",
        "triage_status IN ('new', 'reviewed', 'archived')",
    )

    op.create_index("ix_intelligence_items_region", "intelligence_items", ["region"])
    op.create_index("ix_intelligence_items_category", "intelligence_items", ["category"])
    op.create_index("ix_intelligence_items_threat_type", "intelligence_items", ["threat_type"])
    op.create_index("ix_intelligence_items_severity_hint", "intelligence_items", ["severity_hint"])
    op.create_index("ix_intelligence_items_triage_status", "intelligence_items", ["triage_status"])


def downgrade() -> None:
    op.drop_index("ix_intelligence_items_triage_status", table_name="intelligence_items")
    op.drop_index("ix_intelligence_items_severity_hint", table_name="intelligence_items")
    op.drop_index("ix_intelligence_items_threat_type", table_name="intelligence_items")
    op.drop_index("ix_intelligence_items_category", table_name="intelligence_items")
    op.drop_index("ix_intelligence_items_region", table_name="intelligence_items")

    op.drop_constraint(
        "triage_status_valid",
        "intelligence_items",
        type_="check",
    )
    op.drop_constraint(
        "severity_hint_valid",
        "intelligence_items",
        type_="check",
    )
    op.drop_constraint(
        "threat_type_valid",
        "intelligence_items",
        type_="check",
    )
    op.drop_constraint(
        "category_valid",
        "intelligence_items",
        type_="check",
    )
    op.drop_constraint(
        "region_not_blank",
        "intelligence_items",
        type_="check",
    )

    op.drop_column("intelligence_items", "triage_status")
    op.drop_column("intelligence_items", "cve_ids")
    op.drop_column("intelligence_items", "severity_hint")
    op.drop_column("intelligence_items", "threat_type")
    op.drop_column("intelligence_items", "category")
    op.drop_column("intelligence_items", "region")
