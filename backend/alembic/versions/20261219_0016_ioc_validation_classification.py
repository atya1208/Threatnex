"""m21 extend iocs with validation and classification metadata

Revision ID: 20261219_0016
Revises: 20261219_0015
Create Date: 2026-12-19 10:22:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261219_0016"
down_revision: str | Sequence[str] | None = "20261219_0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("iocs", sa.Column("ioc_subtype", sa.String(length=48), nullable=True))
    op.add_column(
        "iocs",
        sa.Column(
            "network_scope",
            sa.String(length=24),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
    )
    op.add_column("iocs", sa.Column("is_routable", sa.Boolean(), nullable=True))
    op.add_column(
        "iocs",
        sa.Column(
            "validation_status",
            sa.String(length=16),
            server_default=sa.text("'valid'"),
            nullable=False,
        ),
    )
    op.add_column(
        "iocs",
        sa.Column(
            "validation_warnings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column(
        "iocs",
        sa.Column(
            "classification_metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column("iocs", sa.Column("classified_at", sa.DateTime(timezone=True), nullable=True))

    op.create_check_constraint(
        "network_scope_valid",
        "iocs",
        "network_scope IN "
        "('public', 'private', 'loopback', 'link_local', 'reserved', 'not_applicable', 'unknown')",
    )
    op.create_check_constraint(
        "validation_status_valid",
        "iocs",
        "validation_status IN ('valid', 'warning', 'invalid')",
    )
    op.create_index("ix_iocs_ioc_subtype", "iocs", ["ioc_subtype"])
    op.create_index("ix_iocs_network_scope", "iocs", ["network_scope"])
    op.create_index("ix_iocs_validation_status", "iocs", ["validation_status"])


def downgrade() -> None:
    op.drop_index("ix_iocs_validation_status", table_name="iocs")
    op.drop_index("ix_iocs_network_scope", table_name="iocs")
    op.drop_index("ix_iocs_ioc_subtype", table_name="iocs")
    op.drop_constraint("validation_status_valid", "iocs", type_="check")
    op.drop_constraint("network_scope_valid", "iocs", type_="check")
    op.drop_column("iocs", "classified_at")
    op.drop_column("iocs", "classification_metadata")
    op.drop_column("iocs", "validation_warnings")
    op.drop_column("iocs", "validation_status")
    op.drop_column("iocs", "is_routable")
    op.drop_column("iocs", "network_scope")
    op.drop_column("iocs", "ioc_subtype")
