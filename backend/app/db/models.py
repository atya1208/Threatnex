from __future__ import annotations

from uuid import UUID, uuid4

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.db.base import Base, TimestampMixin


class Organization(TimestampMixin, Base):
    """Tenant boundary root for future hybrid multi-tenant isolation.

    Note (M02): Organization ownership conventions are established here.
    Full tenant isolation, explicit authorization checks, and PostgreSQL
    Row-Level Security (RLS) policies will be implemented in M03, M04, and M09.
    """

    __tablename__ = "organizations"
    __table_args__ = (
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        CheckConstraint(
            "slug = lower(btrim(slug)) AND btrim(slug) <> ''",
            name="slug_normalized",
        ),
        Index("ix_organizations_is_active", "is_active"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )

    users: Mapped[list[User]] = relationship(back_populates="organization")

    @validates("slug")
    def _normalize_slug(self, _key: str, value: str) -> str:
        return value.strip().lower()

    @validates("name")
    def _normalize_name(self, _key: str, value: str) -> str:
        return value.strip()


class User(TimestampMixin, Base):
    """Foundation user identity record.

    Authentication credentials, password hashes, MFA, and sessions belong
    strictly to M03 and are intentionally absent here.
    """

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "email = lower(btrim(email)) AND btrim(email) <> ''",
            name="email_normalized",
        ),
        Index("ix_users_organization_id", "organization_id"),
        Index("ix_users_is_active", "is_active"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="SET NULL"),
        nullable=True,
    )
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )

    organization: Mapped[Organization | None] = relationship(back_populates="users")

    @validates("email")
    def _normalize_email(self, _key: str, value: str) -> str:
        return value.strip().lower()
