from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.db.base import Base, TimestampMixin


class Organization(TimestampMixin, Base):
    """Tenant boundary root for hybrid multi-tenant isolation."""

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
    """User identity and M03 authentication credential record (Argon2id hash only)."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "email = lower(btrim(email)) AND btrim(email) <> ''",
            name="email_normalized",
        ),
        CheckConstraint("failed_login_attempts >= 0", name="failed_login_non_negative"),
        CheckConstraint("role IN ('admin', 'analyst', 'viewer')", name="role_valid"),
        Index("ix_users_organization_id", "organization_id"),
        Index("ix_users_is_active", "is_active"),
        Index("ix_users_org_role_active", "organization_id", "role", "is_active"),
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
    display_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    role: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="viewer",
        server_default=text("'viewer'"),
    )
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    failed_login_attempts: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )

    organization: Mapped[Organization | None] = relationship(back_populates="users")
    sessions: Mapped[list[UserSession]] = relationship(back_populates="user")

    @validates("email")
    def _normalize_email(self, _key: str, value: str) -> str:
        return value.strip().lower()


class UserSession(TimestampMixin, Base):
    """Server-side opaque session record (stores ONLY SHA-256 digests of tokens)."""

    __tablename__ = "user_sessions"
    __table_args__ = (
        CheckConstraint("char_length(token_hash) = 64", name="token_hash_len"),
        CheckConstraint("char_length(csrf_token_hash) = 64", name="csrf_token_hash_len"),
        Index("ix_user_sessions_user_id", "user_id"),
        Index("ix_user_sessions_organization_id", "organization_id"),
        Index("ix_user_sessions_expires_at", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    csrf_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)

    user: Mapped[User] = relationship(back_populates="sessions")


class WorkspaceState(TimestampMixin, Base):
    """Singleton row guarding one-time initial administrator bootstrap."""

    __tablename__ = "workspace_state"
    __table_args__ = (CheckConstraint("id = 1", name="singleton_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    bootstrapped: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    bootstrapped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    default_organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="SET NULL"),
        nullable=True,
    )


class AuditLog(Base):
    """Append-only, org-scoped audit event record with redacted JSONB details."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_organization_id", "organization_id"),
        Index("ix_audit_logs_actor_user_id", "actor_user_id"),
        Index("ix_audit_logs_action", "action"),
        Index("ix_audit_logs_created_at", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    actor_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    details: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class UserSettings(TimestampMixin, Base):
    """Per-user persisted preferences (M10), protected by org-scoped RLS."""

    __tablename__ = "user_settings"
    __table_args__ = (
        CheckConstraint("theme IN ('dark', 'light')", name="theme_valid"),
        CheckConstraint("density IN ('default', 'compact')", name="density_valid"),
        Index("ix_user_settings_organization_id", "organization_id"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    theme: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
        default="dark",
        server_default=text("'dark'"),
    )
    timezone: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="UTC",
        server_default=text("'UTC'"),
    )
    density: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="default",
        server_default=text("'default'"),
    )
    auto_defang_iocs: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    ai_assistant_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )


class AnalystTask(TimestampMixin, Base):
    """Org-scoped analyst task record (M07), protected by fail-closed RLS."""

    __tablename__ = "analyst_tasks"
    __table_args__ = (
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint(
            "status IN ('todo', 'in_progress', 'blocked', 'done')",
            name="status_valid",
        ),
        CheckConstraint(
            "priority IN ('low', 'medium', 'high', 'critical')",
            name="priority_valid",
        ),
        Index("ix_analyst_tasks_organization_id", "organization_id"),
        Index("ix_analyst_tasks_owner_user_id", "owner_user_id"),
        Index("ix_analyst_tasks_org_status_priority", "organization_id", "status", "priority"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="todo",
        server_default=text("'todo'"),
    )
    priority: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="medium",
        server_default=text("'medium'"),
    )
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @validates("title")
    def _normalize_title(self, _key: str, value: str) -> str:
        return value.strip()


class AnalystNote(TimestampMixin, Base):
    """Org-scoped analyst note with explicit epistemic label (M07), protected by RLS."""

    __tablename__ = "analyst_notes"
    __table_args__ = (
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint("btrim(content) <> ''", name="content_not_blank"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        Index("ix_analyst_notes_organization_id", "organization_id"),
        Index("ix_analyst_notes_author_user_id", "author_user_id"),
        Index("ix_analyst_notes_task_id", "task_id"),
        Index("ix_analyst_notes_epistemic_label", "epistemic_label"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    author_user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    task_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("analyst_tasks.id", ondelete="SET NULL"),
        nullable=True,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="observed_fact",
        server_default=text("'observed_fact'"),
    )

    @validates("title")
    def _normalize_title(self, _key: str, value: str) -> str:
        return value.strip()

    @validates("content")
    def _normalize_content(self, _key: str, value: str) -> str:
        return value.strip()


class IntelligenceSource(TimestampMixin, Base):
    """Shared or org-private threat intelligence source registry (M11)."""

    __tablename__ = "intelligence_sources"
    __table_args__ = (
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        CheckConstraint("btrim(url) <> ''", name="url_not_blank"),
        CheckConstraint(
            "source_type IN ('rss', 'atom', 'json_api', 'advisory_feed', 'manual')",
            name="source_type_valid",
        ),
        CheckConstraint(
            "category IN ('cert_advisory', 'news', 'vulnerability', 'threat_research', 'ioc_feed')",
            name="category_valid",
        ),
        CheckConstraint(
            "poll_interval_minutes >= 15 AND poll_interval_minutes <= 10080",
            name="poll_interval_range",
        ),
        CheckConstraint(
            "reliability_tier IN ("
            "'A_completely_reliable', 'B_usually_reliable', 'C_fairly_reliable', "
            "'D_not_usually_reliable', 'E_unreliable', 'F_cannot_be_judged')",
            name="reliability_tier_valid",
        ),
        CheckConstraint(
            "last_status IN ('never_fetched', 'ok', 'error', 'rate_limited')",
            name="last_status_valid",
        ),
        Index("ix_intelligence_sources_organization_id", "organization_id"),
        Index("ix_intelligence_sources_category_type", "category", "source_type"),
        Index("ix_intelligence_sources_is_enabled", "is_enabled"),
        Index(
            "uq_intelligence_sources_shared_url",
            text("lower(url)"),
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_intelligence_sources_org_url",
            "organization_id",
            text("lower(url)"),
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    region: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="global",
        server_default=text("'global'"),
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    poll_interval_minutes: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=60,
        server_default=text("60"),
    )
    reliability_tier: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="F_cannot_be_judged",
        server_default=text("'F_cannot_be_judged'"),
    )
    reliability_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="never_fetched",
        server_default=text("'never_fetched'"),
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    @validates("name")
    def _normalize_name(self, _key: str, value: str) -> str:
        return value.strip()

    @validates("url")
    def _normalize_url(self, _key: str, value: str) -> str:
        return value.strip()

    @validates("region")
    def _normalize_region(self, _key: str, value: str) -> str:
        return value.strip().lower() or "global"
