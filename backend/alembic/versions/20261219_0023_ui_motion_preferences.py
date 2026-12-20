"""p1 additive ui motion and ambient background preferences on user_settings

Revision ID: 20261219_0023
Revises: 20261219_0022
Create Date: 2026-12-19 15:05:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "20261219_0023"
down_revision: str | Sequence[str] | None = "20261219_0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "user_settings",
        sa.Column(
            "background_effect",
            sa.String(length=16),
            server_default=sa.text("'none'"),
            nullable=False,
        ),
    )
    op.add_column(
        "user_settings",
        sa.Column(
            "reduced_motion_override",
            sa.String(length=16),
            server_default=sa.text("'system'"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        "bg_effect_valid",
        "user_settings",
        "background_effect IN ('none', 'snow')",
    )
    op.create_check_constraint(
        "motion_valid",
        "user_settings",
        "reduced_motion_override IN ('system', 'reduce', 'allow')",
    )


def downgrade() -> None:
    op.drop_constraint("motion_valid", "user_settings", type_="check")
    op.drop_constraint("bg_effect_valid", "user_settings", type_="check")
    op.drop_column("user_settings", "reduced_motion_override")
    op.drop_column("user_settings", "background_effect")
