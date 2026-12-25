from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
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
    is_super_admin: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    custom_role_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("custom_roles.id", ondelete="SET NULL"),
        nullable=True,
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
        CheckConstraint("background_effect IN ('none', 'snow')", name="bg_effect_valid"),
        CheckConstraint(
            "reduced_motion_override IN ('system', 'reduce', 'allow')",
            name="motion_valid",
        ),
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
    background_effect: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="none",
        server_default=text("'none'"),
    )
    reduced_motion_override: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="system",
        server_default=text("'system'"),
    )
    preferred_sectors: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    preferred_regions: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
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
    adapter_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    auth_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="none", server_default=text("'none'")
    )
    secret_env_var_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    terms_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    attribution_notice: Mapped[str | None] = mapped_column(String(240), nullable=True)
    quota_per_minute: Mapped[int | None] = mapped_column(Integer, nullable=True)
    quota_per_day: Mapped[int | None] = mapped_column(Integer, nullable=True)
    privacy_classification: Mapped[str] = mapped_column(
        String(32), nullable=False, default="public_feed", server_default=text("'public_feed'")
    )
    last_health_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    last_health_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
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


class IntelligenceItem(TimestampMixin, Base):
    """Ingested threat intelligence item with provenance snapshot (M12)."""

    __tablename__ = "intelligence_items"
    __table_args__ = (
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint("btrim(canonical_url) <> ''", name="canonical_url_not_blank"),
        CheckConstraint(
            "btrim(source_name_snapshot) <> ''",
            name="source_name_snapshot_not_blank",
        ),
        CheckConstraint("content_hash ~ '^[0-9a-f]{64}$'", name="content_hash_hex"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        CheckConstraint("btrim(region) <> ''", name="region_not_blank"),
        CheckConstraint(
            "category IN ('cert_advisory', 'news', 'vulnerability', 'threat_research', 'ioc_feed')",
            name="category_valid",
        ),
        CheckConstraint(
            "threat_type IN "
            "('apt', 'ransomware', 'vulnerability', 'phishing', "
            "'malware', 'supply_chain', 'advisory', 'general')",
            name="threat_type_valid",
        ),
        CheckConstraint(
            "severity_hint IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="severity_hint_valid",
        ),
        CheckConstraint(
            "triage_status IN ('new', 'reviewed', 'archived')",
            name="triage_status_valid",
        ),
        CheckConstraint("word_count >= 0", name="word_count_non_negative"),
        CheckConstraint(
            "processing_status IN ('pending', 'processed', 'failed')",
            name="processing_status_valid",
        ),
        CheckConstraint(
            "normalized_fingerprint IS NULL OR normalized_fingerprint ~ '^[0-9a-f]{64}$'",
            name="normalized_fingerprint_hex",
        ),
        UniqueConstraint(
            "source_id",
            "canonical_url",
            name="uq_intelligence_items_source_canonical_url",
        ),
        Index("ix_intelligence_items_collected_at", "collected_at"),
        Index("ix_intelligence_items_published_at", "published_at"),
        Index("ix_intelligence_items_source_id", "source_id"),
        Index("ix_intelligence_items_organization_id", "organization_id"),
        Index("ix_intelligence_items_region", "region"),
        Index("ix_intelligence_items_category", "category"),
        Index("ix_intelligence_items_threat_type", "threat_type"),
        Index("ix_intelligence_items_severity_hint", "severity_hint"),
        Index("ix_intelligence_items_triage_status", "triage_status"),
        Index("ix_intelligence_items_processing_status", "processing_status"),
        Index("ix_intelligence_items_normalized_fingerprint", "normalized_fingerprint"),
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
    source_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_sources.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_name_snapshot: Mapped[str] = mapped_column(String(160), nullable=False)
    external_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    canonical_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_categories: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    region: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="global",
        server_default=text("'global'"),
    )
    category: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="news",
        server_default=text("'news'"),
    )
    threat_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="general",
        server_default=text("'general'"),
    )
    severity_hint: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="unknown",
        server_default=text("'unknown'"),
    )
    cve_ids: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    triage_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="new",
        server_default=text("'new'"),
    )
    normalized_title: Mapped[str | None] = mapped_column(Text, nullable=True)
    cleaned_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    normalized_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    extracted_iocs: Mapped[dict[str, list[str]]] = mapped_column(
        JSONB,
        nullable=False,
        default=lambda: {"ipv4": [], "domains": [], "urls": [], "hashes": [], "emails": []},
        server_default=text(
            '\'{"ipv4":[],"domains":[],"urls":[],"hashes":[],"emails":[]}\'::jsonb'
        ),
    )
    mitre_techniques: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    word_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    processing_status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="pending",
        server_default=text("'pending'"),
    )
    processor_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FeedFetchRun(Base):
    """Audit/health record for a single feed fetch attempt (M12)."""

    __tablename__ = "feed_fetch_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('ok', 'error', 'rate_limited', 'ssrf_blocked')",
            name="status_valid",
        ),
        CheckConstraint("items_fetched >= 0", name="items_fetched_non_negative"),
        CheckConstraint("items_created >= 0", name="items_created_non_negative"),
        CheckConstraint("items_skipped >= 0", name="items_skipped_non_negative"),
        CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        Index("ix_feed_fetch_runs_source_started", "source_id", "started_at"),
        Index("ix_feed_fetch_runs_organization_id", "organization_id"),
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
    source_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_sources.id", ondelete="CASCADE"),
        nullable=False,
    )
    triggered_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    items_fetched: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    items_created: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    items_skipped: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    duration_ms: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CertInAdvisory(TimestampMixin, Base):
    """CERT-In advisory record with hybrid shared/org-scoped RLS (M13)."""

    __tablename__ = "certin_advisories"
    __table_args__ = (
        CheckConstraint("btrim(advisory_id) <> ''", name="advisory_id_not_blank"),
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint("btrim(original_url) <> ''", name="original_url_not_blank"),
        CheckConstraint(
            "advisory_type IN ('vulnerability_note', 'security_advisory', 'alert', 'guideline')",
            name="advisory_type_valid",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="severity_valid",
        ),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        CheckConstraint(
            "triage_status IN ('new', 'reviewing', 'actionable', 'mitigated', 'archived')",
            name="triage_status_valid",
        ),
        Index("ix_certin_advisories_severity", "severity"),
        Index("ix_certin_advisories_advisory_type", "advisory_type"),
        Index("ix_certin_advisories_triage_status", "triage_status"),
        Index("ix_certin_advisories_published_at", "published_at"),
        Index("ix_certin_advisories_organization_id", "organization_id"),
        Index(
            "uq_certin_advisories_shared_id",
            text("upper(advisory_id)"),
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_certin_advisories_org_id",
            "organization_id",
            text("upper(advisory_id)"),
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
    source_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_sources.id", ondelete="SET NULL"),
        nullable=True,
    )
    intelligence_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    advisory_id: Mapped[str] = mapped_column(String(64), nullable=False)
    advisory_type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="unknown",
        server_default=text("'unknown'"),
    )
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    affected_software: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    cve_ids: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    original_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    region: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="global",
        server_default=text("'global'"),
    )
    category: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="news",
        server_default=text("'news'"),
    )
    threat_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="general",
        server_default=text("'general'"),
    )
    severity_hint: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="unknown",
        server_default=text("'unknown'"),
    )
    cve_ids: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    triage_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="new",
        server_default=text("'new'"),
    )
    triage_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="new",
        server_default=text("'new'"),
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    @validates("advisory_id")
    def _normalize_advisory_id(self, _key: str, value: str) -> str:
        return value.strip().upper()


class SavedSearch(TimestampMixin, Base):
    """Strictly org-private saved search query & filter preset (M15)."""

    __tablename__ = "saved_searches"
    __table_args__ = (
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        Index("ix_saved_searches_org_created_at", "organization_id", "created_at"),
        Index("ix_saved_searches_owner_user_id", "owner_user_id"),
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
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    query_text: Mapped[str | None] = mapped_column(String(256), nullable=True)
    filters: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )

    @validates("name")
    def _normalize_name(self, _key: str, value: str) -> str:
        return value.strip()


class ContentProcessingRun(Base):
    """Audit/telemetry record for M16 content processing runs (hybrid RLS)."""

    __tablename__ = "content_processing_runs"
    __table_args__ = (
        CheckConstraint(
            "mode IN ('pending', 'reprocess_all', 'single_item')",
            name="mode_valid",
        ),
        CheckConstraint(
            "status IN ('ok', 'partial', 'error')",
            name="status_valid",
        ),
        CheckConstraint("items_scanned >= 0", name="items_scanned_non_negative"),
        CheckConstraint("items_processed >= 0", name="items_processed_non_negative"),
        CheckConstraint("items_failed >= 0", name="items_failed_non_negative"),
        CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        Index("ix_content_processing_runs_started_at", "started_at"),
        Index("ix_content_processing_runs_organization_id", "organization_id"),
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
    triggered_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    mode: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    items_scanned: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    items_processed: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    items_failed: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    duration_ms: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IntelligenceCorrelation(TimestampMixin, Base):
    """Transparent deduplication & correlation link between two intelligence items (M17)."""

    __tablename__ = "intelligence_correlations"
    __table_args__ = (
        CheckConstraint("left_item_id < right_item_id", name="left_lt_right"),
        CheckConstraint(
            "relation_type IN "
            "('exact_duplicate', 'near_duplicate', 'shared_ioc', 'shared_cve', 'shared_mitre')",
            name="relation_type_valid",
        ),
        CheckConstraint(
            "similarity_score >= 0.0 AND similarity_score <= 1.0",
            name="similarity_score_range",
        ),
        CheckConstraint(
            "review_status IN ('auto_detected', 'confirmed', 'dismissed')",
            name="review_status_valid",
        ),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        Index(
            "uq_intel_corr_shared_pair",
            "left_item_id",
            "right_item_id",
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_intel_corr_org_pair",
            "organization_id",
            "left_item_id",
            "right_item_id",
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
        Index("ix_intelligence_correlations_left_item_id", "left_item_id"),
        Index("ix_intelligence_correlations_right_item_id", "right_item_id"),
        Index("ix_intelligence_correlations_relation_type", "relation_type"),
        Index("ix_intelligence_correlations_review_status", "review_status"),
        Index("ix_intelligence_correlations_organization_id", "organization_id"),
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
    left_item_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="CASCADE"),
        nullable=False,
    )
    right_item_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="CASCADE"),
        nullable=False,
    )
    relation_type: Mapped[str] = mapped_column(String(24), nullable=False)
    similarity_score: Mapped[float] = mapped_column(Float, nullable=False)
    match_reasons: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    review_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="auto_detected",
        server_default=text("'auto_detected'"),
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="hypothesis",
        server_default=text("'hypothesis'"),
    )
    detector_version: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="m17.1",
        server_default=text("'m17.1'"),
    )
    reviewed_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CorrelationRun(Base):
    """Audit/telemetry record for M17 deduplication & correlation runs (hybrid RLS)."""

    __tablename__ = "correlation_runs"
    __table_args__ = (
        CheckConstraint("scope IN ('org', 'all')", name="scope_valid"),
        CheckConstraint("status IN ('ok', 'error')", name="status_valid"),
        CheckConstraint("items_compared >= 0", name="items_compared_non_negative"),
        CheckConstraint("links_created >= 0", name="links_created_non_negative"),
        CheckConstraint("links_updated >= 0", name="links_updated_non_negative"),
        CheckConstraint(
            "exact_duplicates_found >= 0",
            name="exact_duplicates_found_non_negative",
        ),
        CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        Index("ix_correlation_runs_started_at", "started_at"),
        Index("ix_correlation_runs_organization_id", "organization_id"),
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
    triggered_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    items_compared: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    links_created: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    links_updated: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    exact_duplicates_found: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    duration_ms: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IntelligenceBookmark(TimestampMixin, Base):
    """Strictly org-private bookmarked & archived intelligence with immutable provenance (M18)."""

    __tablename__ = "intelligence_bookmarks"
    __table_args__ = (
        CheckConstraint(
            "record_type IN ('intel_item', 'certin_advisory')",
            name="record_type_valid",
        ),
        CheckConstraint(
            "(record_type = 'intel_item' AND certin_advisory_id IS NULL) OR "
            "(record_type = 'certin_advisory' AND intel_item_id IS NULL)",
            name="target_type_integrity",
        ),
        CheckConstraint("btrim(title_snapshot) <> ''", name="title_snapshot_not_blank"),
        CheckConstraint(
            "btrim(source_name_snapshot) <> ''",
            name="source_name_snapshot_not_blank",
        ),
        CheckConstraint(
            "btrim(original_url_snapshot) <> ''",
            name="original_url_snapshot_not_blank",
        ),
        CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        CheckConstraint(
            "priority IN ('low', 'medium', 'high', 'critical')",
            name="priority_valid",
        ),
        CheckConstraint("btrim(folder) <> ''", name="folder_not_blank"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        Index(
            "uq_intel_bookmarks_org_item",
            "organization_id",
            "intel_item_id",
            unique=True,
            postgresql_where=text("intel_item_id IS NOT NULL"),
        ),
        Index(
            "uq_intel_bookmarks_org_certin",
            "organization_id",
            "certin_advisory_id",
            unique=True,
            postgresql_where=text("certin_advisory_id IS NOT NULL"),
        ),
        Index(
            "ix_intelligence_bookmarks_org_archived_created",
            "organization_id",
            "is_archived",
            "created_at",
        ),
        Index("ix_intelligence_bookmarks_classification", "classification"),
        Index("ix_intelligence_bookmarks_priority", "priority"),
        Index("ix_intelligence_bookmarks_folder", "folder"),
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
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    record_type: Mapped[str] = mapped_column(String(24), nullable=False)
    intel_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    certin_advisory_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("certin_advisories.id", ondelete="SET NULL"),
        nullable=True,
    )
    title_snapshot: Mapped[str] = mapped_column(Text, nullable=False)
    source_name_snapshot: Mapped[str] = mapped_column(String(255), nullable=False)
    original_url_snapshot: Mapped[str] = mapped_column(Text, nullable=False)
    published_at_snapshot: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    collected_at_snapshot: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    tags: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    classification: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="tlp_green",
        server_default=text("'tlp_green'"),
    )
    priority: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="medium",
        server_default=text("'medium'"),
    )
    folder: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="general",
        server_default=text("'general'"),
    )
    annotation: Mapped[str | None] = mapped_column(Text, nullable=True)
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="analyst_assessment",
        server_default=text("'analyst_assessment'"),
    )
    is_archived: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_preserved: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    retention_hold_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    preserved_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    preserved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IOC(TimestampMixin, Base):
    """Strictly org-private Indicator of Compromise record (M19)."""

    __tablename__ = "iocs"
    __table_args__ = (
        CheckConstraint(
            "ioc_type IN ('ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email')",
            name="ioc_type_valid",
        ),
        CheckConstraint("btrim(raw_value) <> ''", name="raw_value_not_blank"),
        CheckConstraint("btrim(normalized_value) <> ''", name="normalized_value_not_blank"),
        CheckConstraint("btrim(defanged_value) <> ''", name="defanged_value_not_blank"),
        CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        CheckConstraint(
            "status IN ('new', 'active', 'monitoring', 'benign', "
            "'false_positive', 'expired', 'archived')",
            name="status_valid",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="severity_valid",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        CheckConstraint("sighting_count >= 1", name="sighting_count_positive"),
        CheckConstraint(
            "network_scope IN ('public', 'private', 'loopback', "
            "'link_local', 'reserved', 'not_applicable', 'unknown')",
            name="network_scope_valid",
        ),
        CheckConstraint(
            "validation_status IN ('valid', 'warning', 'invalid')",
            name="validation_status_valid",
        ),
        Index(
            "uq_iocs_org_type_normalized",
            "organization_id",
            "ioc_type",
            "normalized_value",
            unique=True,
        ),
        Index("ix_iocs_org_created_at", "organization_id", "created_at"),
        Index("ix_iocs_ioc_type", "ioc_type"),
        Index("ix_iocs_status", "status"),
        Index("ix_iocs_severity", "severity"),
        Index("ix_iocs_normalized_value", "normalized_value"),
        Index("ix_iocs_ioc_subtype", "ioc_subtype"),
        Index("ix_iocs_network_scope", "network_scope"),
        Index("ix_iocs_validation_status", "validation_status"),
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
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    ioc_type: Mapped[str] = mapped_column(String(16), nullable=False)
    raw_value: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_value: Mapped[str] = mapped_column(Text, nullable=False)
    defanged_value: Mapped[str] = mapped_column(Text, nullable=False)
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    intelligence_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    certin_advisory_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("certin_advisories.id", ondelete="SET NULL"),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="new",
        server_default=text("'new'"),
    )
    severity: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="unknown",
        server_default=text("'unknown'"),
    )
    confidence: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=50,
        server_default=text("50"),
    )
    classification: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="tlp_amber",
        server_default=text("'tlp_amber'"),
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    tags: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sighting_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default=text("1"),
    )
    ioc_subtype: Mapped[str | None] = mapped_column(String(48), nullable=True)
    network_scope: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="unknown",
        server_default=text("'unknown'"),
    )
    is_routable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    validation_status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="valid",
        server_default=text("'valid'"),
    )
    validation_warnings: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    classification_metadata: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    classified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IOCImportBatch(TimestampMixin, Base):
    """Strictly org-private bulk IOC import batch header & counters (M20)."""

    __tablename__ = "ioc_import_batches"
    __table_args__ = (
        CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        CheckConstraint("input_format IN ('txt', 'csv')", name="input_format_valid"),
        CheckConstraint(
            "on_duplicate IN ('skip', 'merge_sighting')",
            name="on_duplicate_valid",
        ),
        CheckConstraint(
            "default_severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="default_severity_valid",
        ),
        CheckConstraint(
            "default_confidence >= 0 AND default_confidence <= 100",
            name="default_confidence_range",
        ),
        CheckConstraint(
            "default_classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="default_classification_valid",
        ),
        CheckConstraint(
            "default_epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="default_epistemic_label_valid",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'completed', 'completed_with_errors', 'failed')",
            name="status_valid",
        ),
        CheckConstraint("total_rows >= 0 AND total_rows <= 500", name="total_rows_range"),
        CheckConstraint("created_count >= 0", name="created_count_non_negative"),
        CheckConstraint("merged_count >= 0", name="merged_count_non_negative"),
        CheckConstraint("duplicate_count >= 0", name="duplicate_count_non_negative"),
        CheckConstraint("invalid_count >= 0", name="invalid_count_non_negative"),
        CheckConstraint("failed_count >= 0", name="failed_count_non_negative"),
        CheckConstraint("pending_count >= 0", name="pending_count_non_negative"),
        CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        Index("ix_ioc_import_batches_org_created_at", "organization_id", "created_at"),
        Index("ix_ioc_import_batches_status", "status"),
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
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    input_format: Mapped[str] = mapped_column(String(16), nullable=False)
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    on_duplicate: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="skip",
        server_default=text("'skip'"),
    )
    default_severity: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="unknown",
        server_default=text("'unknown'"),
    )
    default_confidence: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=50,
        server_default=text("50"),
    )
    default_classification: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="tlp_amber",
        server_default=text("'tlp_amber'"),
    )
    default_epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    default_tags: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="pending",
        server_default=text("'pending'"),
    )
    total_rows: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    created_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    merged_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    duplicate_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    invalid_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    failed_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    pending_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    duration_ms: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IOCImportItem(Base):
    """Per-row telemetry & outcome record for M20 bulk IOC import batches."""

    __tablename__ = "ioc_import_items"
    __table_args__ = (
        CheckConstraint("row_number >= 1", name="row_number_positive"),
        CheckConstraint(
            "item_status IN ('pending', 'created', 'merged', 'duplicate', 'invalid', 'failed')",
            name="item_status_valid",
        ),
        Index("ix_ioc_import_items_batch_row", "batch_id", "row_number"),
        Index("ix_ioc_import_items_batch_status", "batch_id", "item_status"),
        Index("ix_ioc_import_items_org_created_at", "organization_id", "created_at"),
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
    batch_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("ioc_import_batches.id", ondelete="CASCADE"),
        nullable=False,
    )
    row_number: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_value: Mapped[str] = mapped_column(Text, nullable=False)
    detected_ioc_type: Mapped[str | None] = mapped_column(String(16), nullable=True)
    normalized_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    defanged_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    item_status: Mapped[str] = mapped_column(String(24), nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    ioc_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("iocs.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class IOCEnrichmentRecord(TimestampMixin, Base):
    """Strictly org-private per-provider passive enrichment record (M22)."""

    __tablename__ = "ioc_enrichment_records"
    __table_args__ = (
        CheckConstraint(
            "provider ~ '^[a-z][a-z0-9_]{1,47}$'",
            name="provider_valid",
        ),
        CheckConstraint("btrim(lookup_target) <> ''", name="lookup_target_not_blank"),
        CheckConstraint(
            "status IN ('ok', 'no_data', 'unsupported', 'timeout', 'rate_limited', "
            "'quota_exhausted', 'provider_error', 'partial', 'error', 'ssrf_blocked')",
            name="status_valid",
        ),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        Index(
            "ix_ioc_enrich_records_org_ioc_queried",
            "organization_id",
            "ioc_id",
            "queried_at",
        ),
        Index(
            "ix_ioc_enrich_records_ioc_prov_queried",
            "ioc_id",
            "provider",
            "queried_at",
        ),
        Index("ix_ioc_enrich_records_status", "status"),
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
    ioc_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("iocs.id", ondelete="CASCADE"),
        nullable=False,
    )
    triggered_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    lookup_target: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    normalized_data: Mapped[dict[str, object]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    limitations: Mapped[str | None] = mapped_column(Text, nullable=True)
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    queried_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IOCEnrichmentRun(Base):
    """Strictly org-private IOC enrichment execution run telemetry (M22)."""

    __tablename__ = "ioc_enrichment_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('ok', 'partial', 'unavailable', 'error')",
            name="status_valid",
        ),
        CheckConstraint("succeeded_count >= 0", name="succeeded_count_non_negative"),
        CheckConstraint("no_data_count >= 0", name="no_data_count_non_negative"),
        CheckConstraint("unsupported_count >= 0", name="unsupported_count_non_negative"),
        CheckConstraint("failed_count >= 0", name="failed_count_non_negative"),
        CheckConstraint("duration_ms >= 0", name="duration_ms_non_negative"),
        Index("ix_ioc_enrich_runs_org_started", "organization_id", "started_at"),
        Index("ix_ioc_enrich_runs_ioc_started", "ioc_id", "started_at"),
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
    ioc_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("iocs.id", ondelete="CASCADE"),
        nullable=False,
    )
    triggered_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    providers_requested: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    succeeded_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    no_data_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    unsupported_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    failed_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    duration_ms: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IOCReputationResult(TimestampMixin, Base):
    """Strictly org-private recorded IOC reputation verdict (M23)."""

    __tablename__ = "ioc_reputation_results"
    __table_args__ = (
        CheckConstraint(
            "provider IN ('internal_intel_sightings', 'certin_crossref', "
            "'enrichment_signals', 'public_blocklist_note', 'manual_provider_report')",
            name="provider_valid",
        ),
        CheckConstraint(
            "verdict IN ('malicious', 'suspicious', 'benign', 'unknown', 'unavailable')",
            name="verdict_valid",
        ),
        CheckConstraint(
            "provider_score IS NULL OR (provider_score >= 0 AND provider_score <= 100)",
            name="provider_score_range",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        Index(
            "ix_ioc_rep_results_org_ioc_checked",
            "organization_id",
            "ioc_id",
            "checked_at",
        ),
        Index(
            "ix_ioc_rep_results_ioc_prov_checked",
            "ioc_id",
            "provider",
            "checked_at",
        ),
        Index("ix_ioc_rep_results_verdict", "verdict"),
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
    ioc_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("iocs.id", ondelete="CASCADE"),
        nullable=False,
    )
    recorded_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    verdict: Mapped[str] = mapped_column(String(20), nullable=False)
    provider_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    source_reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_signals: Mapped[dict[str, object]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    limitations: Mapped[str | None] = mapped_column(Text, nullable=True)
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IOCRiskAssessment(TimestampMixin, Base):
    """Strictly org-private explainable IOC risk assessment snapshot (M23)."""

    __tablename__ = "ioc_risk_assessments"
    __table_args__ = (
        CheckConstraint(
            "risk_band IN ('critical', 'high', 'medium', 'low', 'unknown')",
            name="risk_band_valid",
        ),
        CheckConstraint(
            "(risk_band = 'unknown' AND risk_score IS NULL) OR "
            "(risk_band <> 'unknown' AND risk_score >= 0 AND risk_score <= 100)",
            name="risk_score_consistency",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "data_completeness IN ('complete', 'partial', 'insufficient')",
            name="data_completeness_valid",
        ),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        CheckConstraint("missing_evidence_count >= 0", name="missing_evidence_non_neg"),
        CheckConstraint("btrim(explanation_summary) <> ''", name="explanation_not_blank"),
        Index(
            "ix_ioc_risk_assess_org_ioc_at",
            "organization_id",
            "ioc_id",
            "assessed_at",
        ),
        Index("ix_ioc_risk_assess_org_band", "organization_id", "risk_band"),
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
    ioc_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("iocs.id", ondelete="CASCADE"),
        nullable=False,
    )
    assessed_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    assessment_version: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="m23.1",
        server_default=text("'m23.1'"),
    )
    risk_band: Mapped[str] = mapped_column(String(16), nullable=False)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    data_completeness: Mapped[str] = mapped_column(String(20), nullable=False)
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="hypothesis",
        server_default=text("'hypothesis'"),
    )
    signals: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    limitations: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    missing_evidence_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    explanation_summary: Mapped[str] = mapped_column(Text, nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ThreatActor(TimestampMixin, Base):
    """Hybrid shared / org-private Threat Actor intelligence profile (M24)."""

    __tablename__ = "threat_actors"
    __table_args__ = (
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        CheckConstraint("btrim(slug) <> '' AND slug = lower(slug)", name="slug_normalized"),
        CheckConstraint(
            "actor_type IN ('nation_state', 'cybercrime', 'hacktivist', 'insider', 'unknown')",
            name="actor_type_valid",
        ),
        CheckConstraint(
            "sophistication IN ('none', 'minimal', 'intermediate', 'advanced', "
            "'expert', 'strategic', 'unknown')",
            name="sophistication_valid",
        ),
        CheckConstraint(
            "primary_motivation IN ('espionage', 'financial', 'sabotage', "
            "'ideology', 'notoriety', 'unknown')",
            name="motivation_valid",
        ),
        CheckConstraint(
            "activity_status IN ('active', 'dormant', 'historic', 'unknown')",
            name="activity_status_valid",
        ),
        CheckConstraint(
            "attribution_confidence >= 0 AND attribution_confidence <= 100",
            name="attr_confidence_range",
        ),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        Index(
            "uq_threat_actors_shared_slug",
            "slug",
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_threat_actors_org_slug",
            "organization_id",
            "slug",
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
        Index("ix_threat_actors_actor_type", "actor_type"),
        Index("ix_threat_actors_activity_status", "activity_status"),
        Index("ix_threat_actors_motivation", "primary_motivation"),
        Index("ix_threat_actors_org_updated_at", "organization_id", "updated_at"),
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
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(160), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    actor_type: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    sophistication: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    primary_motivation: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    suspected_origin: Mapped[str | None] = mapped_column(String(120), nullable=True)
    target_sectors: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    target_regions: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    mitre_techniques: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    activity_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attribution_confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="analyst_assessment",
        server_default=text("'analyst_assessment'"),
    )
    classification: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="tlp_amber",
        server_default=text("'tlp_amber'"),
    )


class ThreatActorEvidence(TimestampMixin, Base):
    """Provenance-backed attribution evidence linked to a Threat Actor (M24)."""

    __tablename__ = "threat_actor_evidence"
    __table_args__ = (
        CheckConstraint(
            "evidence_type IN ('ioc_link', 'intel_item', 'certin_advisory', "
            "'external_report', 'analyst_note')",
            name="evidence_type_valid",
        ),
        CheckConstraint(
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
        CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        CheckConstraint("btrim(summary) <> ''", name="summary_not_blank"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        Index("ix_threat_actor_ev_actor_created", "actor_id", "created_at"),
        Index("ix_threat_actor_ev_ioc_id", "ioc_id"),
        Index("ix_threat_actor_ev_intel_id", "intelligence_item_id"),
        Index("ix_threat_actor_ev_certin_id", "certin_advisory_id"),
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
    actor_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_actors.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(24), nullable=False)
    ioc_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("iocs.id", ondelete="SET NULL"),
        nullable=True,
    )
    intelligence_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    certin_advisory_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("certin_advisories.id", ondelete="SET NULL"),
        nullable=True,
    )
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MalwareFamily(TimestampMixin, Base):
    """Hybrid shared / org-private Malware Intelligence family profile (M25)."""

    __tablename__ = "malware_families"
    __table_args__ = (
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        CheckConstraint("btrim(slug) <> '' AND slug = lower(slug)", name="slug_normalized"),
        CheckConstraint(
            "malware_type IN ('ransomware', 'rat', 'infostealer', 'loader', 'backdoor', "
            "'wiper', 'trojan', 'rootkit', 'botnet', 'webshell', 'spyware', 'dropper', "
            "'other', 'unknown')",
            name="malware_type_valid",
        ),
        CheckConstraint(
            "activity_status IN ('active', 'dormant', 'historic', 'unknown')",
            name="activity_status_valid",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        Index(
            "uq_malware_families_shared_slug",
            "slug",
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_malware_families_org_slug",
            "organization_id",
            "slug",
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
        Index("ix_malware_families_malware_type", "malware_type"),
        Index("ix_malware_families_activity_status", "activity_status"),
        Index("ix_malware_families_org_updated_at", "organization_id", "updated_at"),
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
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(160), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    malware_type: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    target_platforms: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    capabilities: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    behaviours: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    mitre_techniques: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    activity_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="analyst_assessment",
        server_default=text("'analyst_assessment'"),
    )
    classification: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="tlp_amber",
        server_default=text("'tlp_amber'"),
    )


class MalwareReference(TimestampMixin, Base):
    """Provenance-backed reference linked to a Malware Family (M25)."""

    __tablename__ = "malware_references"
    __table_args__ = (
        CheckConstraint(
            "reference_type IN ('ioc_link', 'threat_actor_link', 'intel_item', "
            "'certin_advisory', 'external_report', 'analyst_note')",
            name="reference_type_valid",
        ),
        CheckConstraint(
            "(reference_type = 'ioc_link' AND threat_actor_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(reference_type = 'threat_actor_link' AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(reference_type = 'intel_item' AND ioc_id IS NULL "
            "AND threat_actor_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(reference_type = 'certin_advisory' AND ioc_id IS NULL "
            "AND threat_actor_id IS NULL AND intelligence_item_id IS NULL) OR "
            "(reference_type IN ('external_report', 'analyst_note') AND ioc_id IS NULL "
            "AND threat_actor_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL)",
            name="target_fk_consistency",
        ),
        CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        CheckConstraint("btrim(summary) <> ''", name="summary_not_blank"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        Index("ix_malware_refs_malware_created", "malware_id", "created_at"),
        Index("ix_malware_refs_ioc_id", "ioc_id"),
        Index("ix_malware_refs_actor_id", "threat_actor_id"),
        Index("ix_malware_refs_intel_id", "intelligence_item_id"),
        Index("ix_malware_refs_certin_id", "certin_advisory_id"),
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
    malware_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("malware_families.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    reference_type: Mapped[str] = mapped_column(String(24), nullable=False)
    ioc_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("iocs.id", ondelete="SET NULL"),
        nullable=True,
    )
    threat_actor_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_actors.id", ondelete="SET NULL"),
        nullable=True,
    )
    intelligence_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    certin_advisory_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("certin_advisories.id", ondelete="SET NULL"),
        nullable=True,
    )
    relationship_note: Mapped[str | None] = mapped_column(String(120), nullable=True)
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Campaign(TimestampMixin, Base):
    """Hybrid shared / org-private Campaign Intelligence profile (M26)."""

    __tablename__ = "campaigns"
    __table_args__ = (
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        CheckConstraint("btrim(slug) <> '' AND slug = lower(slug)", name="slug_normalized"),
        CheckConstraint(
            "campaign_type IN ('espionage', 'ransomware', 'financial_fraud', 'supply_chain', "
            "'disinformation', 'sabotage', 'credential_harvesting', 'opportunistic', "
            "'other', 'unknown')",
            name="campaign_type_valid",
        ),
        CheckConstraint(
            "status IN ('active', 'suspected', 'contained', 'historic', 'unknown')",
            name="status_valid",
        ),
        CheckConstraint(
            "first_observed_at IS NULL OR last_observed_at IS NULL "
            "OR last_observed_at >= first_observed_at",
            name="observed_window_valid",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        Index(
            "uq_campaigns_shared_slug",
            "slug",
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_campaigns_org_slug",
            "organization_id",
            "slug",
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
        Index("ix_campaigns_campaign_type", "campaign_type"),
        Index("ix_campaigns_status", "status"),
        Index("ix_campaigns_org_updated_at", "organization_id", "updated_at"),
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
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(160), nullable=False)
    aliases: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    campaign_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    objective: Mapped[str | None] = mapped_column(Text, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_sectors: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    target_regions: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    cve_ids: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    mitre_techniques: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    first_observed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_observed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="analyst_assessment",
        server_default=text("'analyst_assessment'"),
    )
    classification: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="tlp_amber",
        server_default=text("'tlp_amber'"),
    )


class CampaignLink(TimestampMixin, Base):
    """Chronological kill-chain timeline & entity link for a Campaign (M26)."""

    __tablename__ = "campaign_links"
    __table_args__ = (
        CheckConstraint(
            "link_type IN ('threat_actor_link', 'malware_link', 'ioc_link', "
            "'intel_item', 'certin_advisory', 'external_report', 'analyst_note')",
            name="link_type_valid",
        ),
        CheckConstraint(
            "kill_chain_phase IN ('reconnaissance', 'resource_development', 'initial_access', "
            "'execution', 'persistence', 'privilege_escalation', 'defense_evasion', "
            "'credential_access', 'discovery', 'lateral_movement', 'collection', "
            "'command_and_control', 'exfiltration', 'impact', 'unspecified')",
            name="kill_chain_phase_valid",
        ),
        CheckConstraint(
            "(link_type = 'threat_actor_link' AND malware_id IS NULL AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(link_type = 'malware_link' AND threat_actor_id IS NULL AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(link_type = 'ioc_link' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(link_type = 'intel_item' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND ioc_id IS NULL AND certin_advisory_id IS NULL) OR "
            "(link_type = 'certin_advisory' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND ioc_id IS NULL AND intelligence_item_id IS NULL) OR "
            "(link_type IN ('external_report', 'analyst_note') AND threat_actor_id IS NULL "
            "AND malware_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL)",
            name="target_fk_consistency",
        ),
        CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        CheckConstraint("btrim(summary) <> ''", name="summary_not_blank"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        Index("ix_campaign_links_timeline", "campaign_id", "event_at", "created_at"),
        Index("ix_campaign_links_actor_id", "threat_actor_id"),
        Index("ix_campaign_links_malware_id", "malware_id"),
        Index("ix_campaign_links_ioc_id", "ioc_id"),
        Index("ix_campaign_links_intel_id", "intelligence_item_id"),
        Index("ix_campaign_links_certin_id", "certin_advisory_id"),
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
    campaign_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("campaigns.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    link_type: Mapped[str] = mapped_column(String(24), nullable=False)
    kill_chain_phase: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="unspecified",
        server_default=text("'unspecified'"),
    )
    threat_actor_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_actors.id", ondelete="SET NULL"),
        nullable=True,
    )
    malware_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("malware_families.id", ondelete="SET NULL"),
        nullable=True,
    )
    ioc_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("iocs.id", ondelete="SET NULL"),
        nullable=True,
    )
    intelligence_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    certin_advisory_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("certin_advisories.id", ondelete="SET NULL"),
        nullable=True,
    )
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Vulnerability(TimestampMixin, Base):
    """Hybrid shared / org-private Vulnerability Intelligence (CVE) record (M27)."""

    __tablename__ = "vulnerabilities"
    __table_args__ = (
        CheckConstraint(
            "btrim(cve_id) <> '' AND cve_id = upper(cve_id)",
            name="cve_id_normalized",
        ),
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="severity_valid",
        ),
        CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0.0 AND cvss_score <= 10.0)",
            name="cvss_score_range",
        ),
        CheckConstraint(
            "exploitation_status IN "
            "('known_exploited', 'poc_public', 'suspected', 'not_observed', 'unknown')",
            name="exploitation_status_valid",
        ),
        CheckConstraint(
            "remediation_status IN ('unpatched', 'workaround_available', 'patch_available', "
            "'mitigated', 'accepted_risk', 'not_applicable', 'unknown')",
            name="remediation_status_valid",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        Index(
            "uq_vulnerabilities_shared_cve",
            "cve_id",
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_vulnerabilities_org_cve",
            "organization_id",
            "cve_id",
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
        Index("ix_vulnerabilities_severity", "severity"),
        Index("ix_vulnerabilities_exploit_status", "exploitation_status"),
        Index("ix_vulnerabilities_is_kev", "is_kev"),
        Index("ix_vulnerabilities_remediation", "remediation_status"),
        Index("ix_vulnerabilities_org_updated_at", "organization_id", "updated_at"),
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
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cwe_ids: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    affected_vendors: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    affected_products: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    exploitation_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    is_kev: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    kev_due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    epss_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    remediation_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    remediation_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_modified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    classification: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="tlp_green",
        server_default=text("'tlp_green'"),
    )


class VulnerabilityLink(TimestampMixin, Base):
    """Provenance-backed link connecting a CVE to internal CTI entities (M27)."""

    __tablename__ = "vulnerability_links"
    __table_args__ = (
        CheckConstraint(
            "link_type IN ('certin_advisory', 'intel_item', 'campaign_link', "
            "'threat_actor_link', 'malware_link', 'ioc_link', "
            "'external_advisory', 'analyst_note')",
            name="link_type_valid",
        ),
        CheckConstraint(
            "(link_type = 'certin_advisory' AND intelligence_item_id IS NULL "
            "AND campaign_id IS NULL AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND ioc_id IS NULL) OR "
            "(link_type = 'intel_item' AND certin_advisory_id IS NULL "
            "AND campaign_id IS NULL AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND ioc_id IS NULL) OR "
            "(link_type = 'campaign_link' AND certin_advisory_id IS NULL "
            "AND intelligence_item_id IS NULL AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND ioc_id IS NULL) OR "
            "(link_type = 'threat_actor_link' AND certin_advisory_id IS NULL "
            "AND intelligence_item_id IS NULL AND campaign_id IS NULL AND malware_id IS NULL "
            "AND ioc_id IS NULL) OR "
            "(link_type = 'malware_link' AND certin_advisory_id IS NULL "
            "AND intelligence_item_id IS NULL AND campaign_id IS NULL AND threat_actor_id IS NULL "
            "AND ioc_id IS NULL) OR "
            "(link_type = 'ioc_link' AND certin_advisory_id IS NULL "
            "AND intelligence_item_id IS NULL AND campaign_id IS NULL AND threat_actor_id IS NULL "
            "AND malware_id IS NULL) OR "
            "(link_type IN ('external_advisory', 'analyst_note') AND certin_advisory_id IS NULL "
            "AND intelligence_item_id IS NULL AND campaign_id IS NULL AND threat_actor_id IS NULL "
            "AND malware_id IS NULL AND ioc_id IS NULL)",
            name="target_fk_consistency",
        ),
        CheckConstraint("btrim(source_name) <> ''", name="source_name_not_blank"),
        CheckConstraint("btrim(summary) <> ''", name="summary_not_blank"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN "
            "('observed_fact', 'source_claim', 'analyst_assessment', 'hypothesis')",
            name="epistemic_label_valid",
        ),
        Index("ix_vuln_links_vuln_created", "vulnerability_id", "created_at"),
        Index("ix_vuln_links_certin_id", "certin_advisory_id"),
        Index("ix_vuln_links_intel_id", "intelligence_item_id"),
        Index("ix_vuln_links_campaign_id", "campaign_id"),
        Index("ix_vuln_links_actor_id", "threat_actor_id"),
        Index("ix_vuln_links_malware_id", "malware_id"),
        Index("ix_vuln_links_ioc_id", "ioc_id"),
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
    vulnerability_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    link_type: Mapped[str] = mapped_column(String(24), nullable=False)
    certin_advisory_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("certin_advisories.id", ondelete="SET NULL"),
        nullable=True,
    )
    intelligence_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    campaign_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("campaigns.id", ondelete="SET NULL"),
        nullable=True,
    )
    threat_actor_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_actors.id", ondelete="SET NULL"),
        nullable=True,
    )
    malware_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("malware_families.id", ondelete="SET NULL"),
        nullable=True,
    )
    ioc_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("iocs.id", ondelete="SET NULL"),
        nullable=True,
    )
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ThreatReport(TimestampMixin, Base):
    """Org-private threat report record (P2 M36 Report Studio)."""

    __tablename__ = "threat_reports"
    __table_args__ = (
        CheckConstraint("btrim(report_number) <> ''", name="report_num_not_blank"),
        CheckConstraint("btrim(template_key) <> ''", name="template_not_blank"),
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint(
            "workflow_status IN ('draft', 'reviewed', 'approved', 'superseded')",
            name="status_valid",
        ),
        CheckConstraint("version_number >= 1", name="version_positive"),
        CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        CheckConstraint(
            "reporting_period_start IS NULL OR reporting_period_end IS NULL "
            "OR reporting_period_end >= reporting_period_start",
            name="period_valid",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        CheckConstraint(
            "source_context_type IN ('blank', 'ioc', 'threat_actor', 'malware', 'campaign', "
            "'vulnerability', 'certin_advisory', 'intel_item', 'hunt_case')",
            name="context_type_valid",
        ),
        Index(
            "uq_threat_reports_org_num_ver",
            "organization_id",
            "report_number",
            "version_number",
            unique=True,
        ),
        Index(
            "ix_threat_reports_org_status_updated",
            "organization_id",
            "workflow_status",
            "updated_at",
        ),
        Index("ix_threat_reports_template_key", "template_key"),
        Index("ix_threat_reports_context", "source_context_type", "source_context_id"),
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
    parent_report_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_reports.id", ondelete="SET NULL"),
        nullable=True,
    )
    report_number: Mapped[str] = mapped_column(String(64), nullable=False)
    template_key: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    subtitle: Mapped[str | None] = mapped_column(String(240), nullable=True)
    visibility: Mapped[str] = mapped_column(
        String(20), nullable=False, default="org_wide", server_default=text("'org_wide'")
    )
    workflow_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="draft", server_default=text("'draft'")
    )
    version_number: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    classification: Mapped[str] = mapped_column(
        String(24), nullable=False, default="tlp_amber", server_default=text("'tlp_amber'")
    )
    handling_note: Mapped[str | None] = mapped_column(String(240), nullable=True)
    reporting_period_start: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    reporting_period_end: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="analyst_assessment",
        server_default=text("'analyst_assessment'"),
    )
    source_context_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="blank", server_default=text("'blank'")
    )
    source_context_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    sections: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    detection_artifacts: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    visuals_config: Mapped[dict[str, object]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    author_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewer_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approver_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_preserved: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    retention_hold_reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class ReportEvidenceLink(Base):
    """Immutable provenance citation attached to a threat report (P2 M36)."""

    __tablename__ = "report_evidence_links"
    __table_args__ = (
        CheckConstraint("btrim(citation_key) <> ''", name="citation_not_blank"),
        CheckConstraint("btrim(title_snapshot) <> ''", name="title_not_blank"),
        CheckConstraint("btrim(source_name_snapshot) <> ''", name="source_not_blank"),
        CheckConstraint(
            "entity_type IN ('ioc', 'intel_item', 'certin_advisory', 'threat_actor', "
            "'malware', 'campaign', 'vulnerability', 'external_reference', 'analyst_note')",
            name="entity_type_valid",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        Index("uq_report_evidence_citation", "report_id", "citation_key", unique=True),
        Index("ix_report_evidence_report_created", "report_id", "created_at"),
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
    report_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_reports.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    citation_key: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    ioc_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("iocs.id", ondelete="SET NULL"), nullable=True
    )
    intelligence_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    certin_advisory_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("certin_advisories.id", ondelete="SET NULL"),
        nullable=True,
    )
    threat_actor_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_actors.id", ondelete="SET NULL"),
        nullable=True,
    )
    malware_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("malware_families.id", ondelete="SET NULL"),
        nullable=True,
    )
    campaign_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("campaigns.id", ondelete="SET NULL"),
        nullable=True,
    )
    vulnerability_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("vulnerabilities.id", ondelete="SET NULL"),
        nullable=True,
    )
    title_snapshot: Mapped[str] = mapped_column(Text, nullable=False)
    source_name_snapshot: Mapped[str] = mapped_column(String(160), nullable=False)
    reference_url_snapshot: Mapped[str | None] = mapped_column(Text, nullable=True)
    defanged_indicator_snapshot: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_at_snapshot: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    collected_at_snapshot: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="source_claim",
        server_default=text("'source_claim'"),
    )
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ReportVersion(Base):
    """Immutable SHA-256 version snapshot of a threat report (P2 M36)."""

    __tablename__ = "report_versions"
    __table_args__ = (
        CheckConstraint("version_number >= 1", name="version_positive"),
        CheckConstraint(
            "workflow_status IN ('draft', 'reviewed', 'approved', 'superseded')",
            name="status_valid",
        ),
        CheckConstraint("snapshot_sha256 ~ '^[0-9a-f]{64}$'", name="sha256_hex"),
        Index("uq_report_versions_report_ver", "report_id", "version_number", unique=True),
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
    report_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_reports.id", ondelete="CASCADE"),
        nullable=False,
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    workflow_status: Mapped[str] = mapped_column(String(20), nullable=False)
    snapshot_payload: Mapped[dict[str, object]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    snapshot_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    recorded_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    change_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ReportExportJob(Base):
    """Audit ledger of DOCX/PDF/HTML report exports with SHA-256 integrity (P2 M37)."""

    __tablename__ = "report_export_jobs"
    __table_args__ = (
        CheckConstraint("version_number >= 1", name="version_positive"),
        CheckConstraint("export_format IN ('docx', 'pdf', 'html')", name="format_valid"),
        CheckConstraint("visual_style IN ('monochrome_print', 'color_ops')", name="style_valid"),
        CheckConstraint("status IN ('completed', 'failed')", name="status_valid"),
        CheckConstraint("btrim(filename) <> ''", name="filename_not_blank"),
        CheckConstraint(
            "sha256_checksum IS NULL OR sha256_checksum ~ '^[0-9a-f]{64}$'",
            name="sha256_hex",
        ),
        CheckConstraint("file_size_bytes >= 0", name="size_non_negative"),
        Index("ix_report_export_jobs_report_exported", "report_id", "exported_at"),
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
    report_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_reports.id", ondelete="CASCADE"),
        nullable=False,
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    export_format: Mapped[str] = mapped_column(String(10), nullable=False)
    visual_style: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="monochrome_print",
        server_default=text("'monochrome_print'"),
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256_checksum: Mapped[str | None] = mapped_column(String(64), nullable=True)
    file_size_bytes: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    exported_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    exported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class HuntCase(TimestampMixin, Base):
    """Org-private threat hunting case (P3 M30)."""

    __tablename__ = "hunt_cases"
    __table_args__ = (
        CheckConstraint("btrim(case_code) <> ''", name="case_code_not_blank"),
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint(
            "status IN ('open', 'active', 'monitoring', 'closed')", name="status_valid"
        ),
        CheckConstraint("priority IN ('low', 'medium', 'high', 'critical')", name="priority_valid"),
        CheckConstraint(
            "classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="classification_valid",
        ),
        Index("uq_hunt_cases_org_code", "organization_id", "case_code", unique=True),
        Index("ix_hunt_cases_org_status_updated", "organization_id", "status", "updated_at"),
        Index("ix_hunt_cases_owner_user_id", "owner_user_id"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    case_code: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    hypothesis: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="open", server_default=text("'open'")
    )
    priority: Mapped[str] = mapped_column(
        String(16), nullable=False, default="medium", server_default=text("'medium'")
    )
    classification: Mapped[str] = mapped_column(
        String(24), nullable=False, default="tlp_amber", server_default=text("'tlp_amber'")
    )
    tags: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    detection_artifacts: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    owner_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    assigned_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    cloned_from_case_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_cases.id", ondelete="SET NULL"), nullable=True
    )
    is_preserved: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    retention_hold_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    visibility: Mapped[str] = mapped_column(
        String(20), nullable=False, default="org_wide", server_default=text("'org_wide'")
    )
    preserved_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    preserved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class HuntNode(TimestampMixin, Base):
    """Org-private graph node inside a threat hunt case (P3 M31-M32)."""

    __tablename__ = "hunt_nodes"
    __table_args__ = (
        CheckConstraint(
            "node_type IN ('ioc', 'domain', 'ip', 'asn', 'certificate', 'url', 'hash', 'email', "
            "'threat_actor', 'malware', 'campaign', 'vulnerability', 'certin_advisory', "
            "'intel_item', 'custom_artifact')",
            name="node_type_valid",
        ),
        CheckConstraint("btrim(node_key) <> ''", name="node_key_not_blank"),
        CheckConstraint("btrim(label) <> ''", name="label_not_blank"),
        CheckConstraint("btrim(source_name) <> ''", name="source_not_blank"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        Index("uq_hunt_nodes_case_key", "case_id", "node_key", unique=True),
        Index("ix_hunt_nodes_case_type", "case_id", "node_type"),
        Index("ix_hunt_nodes_org_case", "organization_id", "case_id"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_cases.id", ondelete="CASCADE"), nullable=False
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    node_type: Mapped[str] = mapped_column(String(32), nullable=False)
    node_key: Mapped[str] = mapped_column(String(255), nullable=False)
    label: Mapped[str] = mapped_column(String(240), nullable=False)
    defanged_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    ioc_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("iocs.id", ondelete="SET NULL"), nullable=True
    )
    threat_actor_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("threat_actors.id", ondelete="SET NULL"), nullable=True
    )
    malware_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("malware_families.id", ondelete="SET NULL"), nullable=True
    )
    campaign_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("campaigns.id", ondelete="SET NULL"), nullable=True
    )
    vulnerability_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="SET NULL"), nullable=True
    )
    certin_advisory_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("certin_advisories.id", ondelete="SET NULL"),
        nullable=True,
    )
    intelligence_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    node_metadata: Mapped[dict[str, object]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32), nullable=False, default="source_claim", server_default=text("'source_claim'")
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    position_x: Mapped[float | None] = mapped_column(Float, nullable=True)
    position_y: Mapped[float | None] = mapped_column(Float, nullable=True)


class HuntEdge(Base):
    """Org-private graph relationship edge inside a threat hunt case (P3 M31-M32)."""

    __tablename__ = "hunt_edges"
    __table_args__ = (
        CheckConstraint("source_node_id <> target_node_id", name="no_self_loop"),
        CheckConstraint(
            "relation_type IN ('resolves_to', 'hosted_in_asn', 'uses_certificate', "
            "'shares_certificate', 'attributed_to', 'delivers', 'part_of_campaign', "
            "'exploits_cve', 'references', 'co_occurs_with', 'analyst_hypothesis')",
            name="relation_type_valid",
        ),
        CheckConstraint("btrim(source_name) <> ''", name="source_not_blank"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        Index(
            "uq_hunt_edges_case_rel",
            "case_id",
            "source_node_id",
            "target_node_id",
            "relation_type",
            unique=True,
        ),
        Index("ix_hunt_edges_case_id", "case_id"),
        Index("ix_hunt_edges_source_node_id", "source_node_id"),
        Index("ix_hunt_edges_target_node_id", "target_node_id"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_cases.id", ondelete="CASCADE"), nullable=False
    )
    source_node_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_nodes.id", ondelete="CASCADE"), nullable=False
    )
    target_node_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_nodes.id", ondelete="CASCADE"), nullable=False
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    relation_type: Mapped[str] = mapped_column(String(32), nullable=False)
    label: Mapped[str | None] = mapped_column(String(160), nullable=True)
    is_hypothesis: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32), nullable=False, default="source_claim", server_default=text("'source_claim'")
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class HuntEvidence(TimestampMixin, Base):
    """Org-private evidence ledger entry linked to a threat hunt case (P3 M33)."""

    __tablename__ = "hunt_evidence"
    __table_args__ = (
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint(
            "collection_method IN ('api_enrichment', 'manual_pivot', 'feed_ingest', "
            "'certin_advisory', 'analyst_observation', 'sandbox_note', 'external_report')",
            name="method_valid",
        ),
        CheckConstraint("btrim(source_name) <> ''", name="source_not_blank"),
        CheckConstraint("btrim(summary) <> ''", name="summary_not_blank"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        Index("ix_hunt_evidence_case_collected", "case_id", "collected_at"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_cases.id", ondelete="CASCADE"), nullable=False
    )
    node_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_nodes.id", ondelete="SET NULL"), nullable=True
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    collection_method: Mapped[str] = mapped_column(String(32), nullable=False)
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    defanged_indicator: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32), nullable=False, default="source_claim", server_default=text("'source_claim'")
    )
    is_preserved: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    retention_hold_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    preserved_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    preserved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class HuntTimelineEvent(Base):
    """Append-only deterministic timeline / replay step for a hunt case (P3 M34-M35)."""

    __tablename__ = "hunt_timeline_events"
    __table_args__ = (
        CheckConstraint("step_number >= 1", name="step_positive"),
        CheckConstraint(
            "event_type IN ('case_created', 'case_updated', 'case_cloned', 'status_changed', "
            "'node_added', 'edge_added', 'pivot_executed', 'pivot_manual', 'pivot_unavailable', "
            "'evidence_added', 'analyst_note', 'decision', 'preserved', 'report_linked')",
            name="event_type_valid",
        ),
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        Index("uq_hunt_timeline_case_step", "case_id", "step_number", unique=True),
        Index("ix_hunt_timeline_case_occurred", "case_id", "occurred_at"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    case_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_cases.id", ondelete="CASCADE"), nullable=False
    )
    actor_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    step_number: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload: Mapped[dict[str, object]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32), nullable=False, default="observed_fact", server_default=text("'observed_fact'")
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RetentionPolicy(TimestampMixin, Base):
    """Org-scoped configurable retention policy (M18 / M30 / M33 / M08)."""

    __tablename__ = "retention_policies"
    __table_args__ = (
        CheckConstraint(
            "data_class IN ('transient_noise', 'intelligence_items', 'bookmarks', "
            "'enrichment_cache', 'hunt_evidence')",
            name="data_class_valid",
        ),
        CheckConstraint(
            "retention_hours >= 1 AND retention_hours <= 87600", name="retention_hours_range"
        ),
        Index("uq_retention_policies_org_class", "organization_id", "data_class", unique=True),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    data_class: Mapped[str] = mapped_column(String(32), nullable=False)
    retention_hours: Mapped[int] = mapped_column(
        Integer, nullable=False, default=48, server_default=text("48")
    )
    auto_cleanup_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    protect_case_evidence: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    protect_report_linked: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    updated_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class TopicRecommendation(TimestampMixin, Base):
    """Org-scoped deterministic intelligence topic recommendation (P4)."""

    __tablename__ = "topic_recommendations"
    __table_args__ = (
        CheckConstraint("btrim(dedup_key) <> ''", name="dedup_not_blank"),
        CheckConstraint(
            "category IN ('threat_actor_apt', 'malware_rat_loader', "
            "'ransomware_extortion', 'phishing_fraud_bec', "
            "'vulnerability_exploitation', 'ioc_infrastructure', "
            "'campaign_intelligence', 'sector_geography', 'cloud_identity', "
            "'threat_hunting_detection', 'certin_gov_advisory', "
            "'strategic_executive_brief')",
            name="category_valid",
        ),
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint("btrim(why_suggested) <> ''", name="why_not_blank"),
        CheckConstraint("relevance_score >= 0 AND relevance_score <= 100", name="relevance_range"),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="severity_valid",
        ),
        CheckConstraint(
            "source_reliability IS NULL OR source_reliability IN ('A', 'B', 'C', 'D', 'E', 'F')",
            name="reliability_valid",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 90", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        CheckConstraint(
            "data_freshness IN ('fresh', 'aging', 'stale', 'unknown')",
            name="freshness_valid",
        ),
        CheckConstraint(
            "date_range_start IS NULL OR date_range_end IS NULL "
            "OR date_range_end >= date_range_start",
            name="date_window_valid",
        ),
        CheckConstraint("btrim(recommended_template_key) <> ''", name="template_not_blank"),
        Index("uq_topic_recs_org_dedup", "organization_id", "dedup_key", unique=True),
        Index(
            "ix_topic_recs_org_cat_score",
            "organization_id",
            "category",
            "relevance_score",
        ),
        Index("ix_topic_recs_org_generated_at", "organization_id", "generated_at"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    generated_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    dedup_key: Mapped[str] = mapped_column(String(180), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    why_suggested: Mapped[str] = mapped_column(Text, nullable=False)
    relevance_score: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    source_reliability: Mapped[str | None] = mapped_column(String(1), nullable=True)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    epistemic_label: Mapped[str] = mapped_column(
        String(32), nullable=False, default="hypothesis", server_default=text("'hypothesis'")
    )
    data_freshness: Mapped[str] = mapped_column(
        String(16), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    date_range_start: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    date_range_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sectors: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    regions: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    trigger_entities: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    suggested_questions: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    recommended_pivots: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    recommended_template_key: Mapped[str] = mapped_column(String(64), nullable=False)
    limitations: Mapped[str | None] = mapped_column(Text, nullable=True)
    signal_breakdown: Mapped[dict[str, object]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    engine_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="p4.1", server_default=text("'p4.1'")
    )
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class TopicRecommendationDecision(TimestampMixin, Base):
    """Org-shared analyst triage decision linked to a topic recommendation (P4)."""

    __tablename__ = "topic_recommendation_decisions"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('accepted', 'dismissed', 'bookmarked', "
            "'converted_to_hunt', 'converted_to_report')",
            name="decision_valid",
        ),
        Index(
            "uq_topic_rec_decisions_org_rec",
            "organization_id",
            "recommendation_id",
            unique=True,
        ),
        Index(
            "ix_topic_rec_decisions_org_dec_at",
            "organization_id",
            "decision",
            "decided_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    recommendation_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("topic_recommendations.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    linked_hunt_case_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_cases.id", ondelete="SET NULL"), nullable=True
    )
    linked_report_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("threat_reports.id", ondelete="SET NULL"), nullable=True
    )
    linked_bookmark_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_bookmarks.id", ondelete="SET NULL"),
        nullable=True,
    )
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class EnrichmentProviderConfig(TimestampMixin, Base):
    """Org-private data-driven enrichment provider adapter configuration (P5)."""

    __tablename__ = "enrichment_provider_configs"
    __table_args__ = (
        CheckConstraint("adapter_key ~ '^[a-z][a-z0-9_]{1,63}$'", name="adapter_key_slug"),
        CheckConstraint("btrim(display_name) <> ''", name="display_not_blank"),
        CheckConstraint(
            "category IN ('enrichment', 'reputation', 'vulnerability', 'threat_feed', 'sandbox')",
            name="category_valid",
        ),
        CheckConstraint("btrim(official_endpoint) <> ''", name="endpoint_not_blank"),
        CheckConstraint(
            "auth_mode IN ('none', 'api_key_env', 'bearer_env', 'basic_env')",
            name="auth_mode_valid",
        ),
        CheckConstraint(
            "secret_env_var_name IS NULL OR secret_env_var_name ~ '^[A-Z][A-Z0-9_]{2,63}$'",
            name="env_var_format",
        ),
        CheckConstraint("timeout_seconds >= 1 AND timeout_seconds <= 30", name="timeout_range"),
        CheckConstraint("max_retries >= 0 AND max_retries <= 3", name="retries_range"),
        CheckConstraint("quota_per_minute IS NULL OR quota_per_minute > 0", name="quota_min_pos"),
        CheckConstraint("quota_per_day IS NULL OR quota_per_day > 0", name="quota_day_pos"),
        CheckConstraint("daily_requests_used >= 0", name="daily_used_nonneg"),
        CheckConstraint(
            "privacy_classification IN "
            "('public_lookup', 'restricted_internal', 'commercial_external')",
            name="privacy_valid",
        ),
        CheckConstraint(
            "last_health_status IN "
            "('healthy', 'degraded', 'rate_limited', 'unavailable', 'disabled', 'unknown')",
            name="health_valid",
        ),
        Index("uq_enrich_provider_org_key", "organization_id", "adapter_key", unique=True),
        Index(
            "ix_enrich_provider_org_enabled_cat",
            "organization_id",
            "is_enabled",
            "category",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    adapter_key: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(24), nullable=False)
    official_endpoint: Mapped[str] = mapped_column(Text, nullable=False)
    capabilities: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    supported_types: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    auth_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="none", server_default=text("'none'")
    )
    secret_env_var_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    timeout_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=8, server_default=text("8")
    )
    max_retries: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    quota_per_minute: Mapped[int | None] = mapped_column(Integer, nullable=True)
    quota_per_day: Mapped[int | None] = mapped_column(Integer, nullable=True)
    daily_requests_used: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    quota_window_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    attribution_notice: Mapped[str | None] = mapped_column(String(240), nullable=True)
    terms_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    privacy_classification: Mapped[str] = mapped_column(
        String(32), nullable=False, default="public_lookup", server_default=text("'public_lookup'")
    )
    requires_analyst_confirmation_for_confidential: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    opsec_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    limitations: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_health_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    last_health_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error_summary: Mapped[str | None] = mapped_column(String(240), nullable=True)
    updated_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class MitreTactic(TimestampMixin, Base):
    """Hybrid shared / org-private MITRE ATT&CK tactic catalog (M28)."""

    __tablename__ = "mitre_tactics"
    __table_args__ = (
        CheckConstraint("tactic_id ~ '^TA[0-9]{4}$'", name="tactic_id_format"),
        CheckConstraint("domain IN ('enterprise', 'mobile', 'ics')", name="domain_valid"),
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        CheckConstraint("btrim(short_name) <> ''", name="short_name_not_blank"),
        CheckConstraint("display_order >= 1", name="display_order_pos"),
        Index(
            "uq_mitre_tactics_shared",
            "domain",
            "tactic_id",
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_mitre_tactics_org",
            "organization_id",
            "domain",
            "tactic_id",
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
        Index("ix_mitre_tactics_domain_order", "domain", "display_order"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True
    )
    tactic_id: Mapped[str] = mapped_column(String(16), nullable=False)
    domain: Mapped[str] = mapped_column(
        String(24), nullable=False, default="enterprise", server_default=text("'enterprise'")
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    short_name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    display_order: Mapped[int] = mapped_column(Integer, nullable=False)
    attack_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="v20.1", server_default=text("'v20.1'")
    )


class MitreTechnique(TimestampMixin, Base):
    """Hybrid shared / org-private MITRE ATT&CK technique & sub-technique catalog (M28)."""

    __tablename__ = "mitre_techniques"
    __table_args__ = (
        CheckConstraint(
            "technique_id ~ '^T[0-9]{4}(\\.[0-9]{3})?$'",
            name="technique_id_format",
        ),
        CheckConstraint(
            "parent_technique_id IS NULL OR parent_technique_id ~ '^T[0-9]{4}$'",
            name="parent_id_format",
        ),
        CheckConstraint(
            "(is_subtechnique = false AND parent_technique_id IS NULL) OR "
            "(is_subtechnique = true AND parent_technique_id IS NOT NULL)",
            name="subtechnique_parent_consistency",
        ),
        CheckConstraint("domain IN ('enterprise', 'mobile', 'ics')", name="domain_valid"),
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        Index(
            "uq_mitre_tech_shared",
            "domain",
            "technique_id",
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_mitre_tech_org",
            "organization_id",
            "domain",
            "technique_id",
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
        Index("ix_mitre_tech_dom_sub_id", "domain", "is_subtechnique", "technique_id"),
        Index("ix_mitre_tech_parent_id", "parent_technique_id"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True
    )
    technique_id: Mapped[str] = mapped_column(String(24), nullable=False)
    parent_technique_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    is_subtechnique: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    domain: Mapped[str] = mapped_column(
        String(24), nullable=False, default="enterprise", server_default=text("'enterprise'")
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    tactic_ids: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    platforms: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    detection_guidance: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_deprecated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    is_revoked: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    attack_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="v20.1", server_default=text("'v20.1'")
    )
    catalog_source: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="curated_starter",
        server_default=text("'curated_starter'"),
    )
    reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)


class MitreMapping(TimestampMixin, Base):
    """Hybrid shared / org-private evidence-backed ATT&CK technique mapping (M28)."""

    __tablename__ = "mitre_mappings"
    __table_args__ = (
        CheckConstraint(
            "technique_id ~ '^T[0-9]{4}(\\.[0-9]{3})?$'",
            name="technique_id_format",
        ),
        CheckConstraint(
            "tactic_id IS NULL OR tactic_id ~ '^TA[0-9]{4}$'",
            name="tactic_id_format",
        ),
        CheckConstraint(
            "entity_type IN ('threat_actor', 'malware', 'campaign', 'vulnerability', "
            "'ioc', 'intel_item', 'certin_advisory', 'hunt_case')",
            name="entity_type_valid",
        ),
        CheckConstraint(
            "(entity_type = 'threat_actor' AND malware_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'malware' AND threat_actor_id IS NULL AND campaign_id IS NULL "
            "AND vulnerability_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'campaign' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND vulnerability_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'vulnerability' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND ioc_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'ioc' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND vulnerability_id IS NULL AND intelligence_item_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'intel_item' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND vulnerability_id IS NULL AND ioc_id IS NULL "
            "AND certin_advisory_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'certin_advisory' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND vulnerability_id IS NULL AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND hunt_case_id IS NULL) OR "
            "(entity_type = 'hunt_case' AND threat_actor_id IS NULL AND malware_id IS NULL "
            "AND campaign_id IS NULL AND vulnerability_id IS NULL AND ioc_id IS NULL "
            "AND intelligence_item_id IS NULL AND certin_advisory_id IS NULL)",
            name="target_fk_consistency",
        ),
        CheckConstraint("btrim(source_name) <> ''", name="source_not_blank"),
        CheckConstraint("btrim(evidence_summary) <> ''", name="summary_not_blank"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="confidence_range"),
        CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        Index("ix_mitre_mappings_technique_id", "technique_id"),
        Index("ix_mitre_mappings_tactic_id", "tactic_id"),
        Index("ix_mitre_mappings_entity_type", "entity_type"),
        Index("ix_mitre_mappings_org_created_at", "organization_id", "created_at"),
        Index("ix_mitre_mappings_threat_actor_id", "threat_actor_id"),
        Index("ix_mitre_mappings_malware_id", "malware_id"),
        Index("ix_mitre_mappings_campaign_id", "campaign_id"),
        Index("ix_mitre_mappings_vulnerability_id", "vulnerability_id"),
        Index("ix_mitre_mappings_ioc_id", "ioc_id"),
        Index("ix_mitre_mappings_intelligence_item_id", "intelligence_item_id"),
        Index("ix_mitre_mappings_certin_advisory_id", "certin_advisory_id"),
        Index("ix_mitre_mappings_hunt_case_id", "hunt_case_id"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    technique_id: Mapped[str] = mapped_column(String(24), nullable=False)
    tactic_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    threat_actor_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("threat_actors.id", ondelete="SET NULL"), nullable=True
    )
    malware_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("malware_families.id", ondelete="SET NULL"),
        nullable=True,
    )
    campaign_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("campaigns.id", ondelete="SET NULL"), nullable=True
    )
    vulnerability_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="SET NULL"), nullable=True
    )
    ioc_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("iocs.id", ondelete="SET NULL"), nullable=True
    )
    intelligence_item_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("intelligence_items.id", ondelete="SET NULL"),
        nullable=True,
    )
    certin_advisory_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("certin_advisories.id", ondelete="SET NULL"),
        nullable=True,
    )
    hunt_case_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_cases.id", ondelete="SET NULL"), nullable=True
    )
    source_name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_reference_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_summary: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50, server_default=text("50")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="analyst_assessment",
        server_default=text("'analyst_assessment'"),
    )
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EntityCorrelation(TimestampMixin, Base):
    """Cross-entity threat correlation link with provenance & hybrid RLS (M29)."""

    __tablename__ = "entity_correlations"
    __table_args__ = (
        CheckConstraint(
            "left_entity_type IN ('ioc', 'threat_actor', 'malware', 'campaign', 'vulnerability', "
            "'certin_advisory', 'intel_item', 'mitre_technique')",
            name="left_type_valid",
        ),
        CheckConstraint(
            "right_entity_type IN ('ioc', 'threat_actor', 'malware', 'campaign', 'vulnerability', "
            "'certin_advisory', 'intel_item', 'mitre_technique')",
            name="right_type_valid",
        ),
        CheckConstraint("btrim(left_entity_key) <> ''", name="left_key_not_blank"),
        CheckConstraint("btrim(right_entity_key) <> ''", name="right_key_not_blank"),
        CheckConstraint("left_entity_key < right_entity_key", name="canonical_pair_order"),
        CheckConstraint("btrim(left_label_snapshot) <> ''", name="left_label_not_blank"),
        CheckConstraint("btrim(right_label_snapshot) <> ''", name="right_label_not_blank"),
        CheckConstraint(
            "(left_entity_type <> 'ioc' AND right_entity_type <> 'ioc') "
            "OR organization_id IS NOT NULL",
            name="ioc_never_shared",
        ),
        CheckConstraint(
            "relation_type IN ('direct_evidence', 'shared_ioc', 'shared_cve', "
            "'shared_mitre_overlap', 'shared_intel_item', 'shared_certin_advisory', "
            "'co_referenced', 'analyst_linked')",
            name="relation_type_valid",
        ),
        CheckConstraint(
            "correlation_score >= 0.0 AND correlation_score <= 1.0",
            name="score_range",
        ),
        CheckConstraint(
            "review_status IN ('auto_detected', 'confirmed', 'dismissed')",
            name="review_status_valid",
        ),
        CheckConstraint(
            "epistemic_label IN ('observed_fact', 'source_claim', "
            "'analyst_assessment', 'hypothesis', 'not_established')",
            name="epistemic_valid",
        ),
        CheckConstraint("btrim(detector_version) <> ''", name="version_not_blank"),
        Index(
            "uq_entity_corr_shared_pair",
            "left_entity_key",
            "right_entity_key",
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
        Index(
            "uq_entity_corr_org_pair",
            "organization_id",
            "left_entity_key",
            "right_entity_key",
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
        Index("ix_entity_corr_left_key", "left_entity_key"),
        Index("ix_entity_corr_right_key", "right_entity_key"),
        Index("ix_entity_corr_relation_type", "relation_type"),
        Index("ix_entity_corr_review_status", "review_status"),
        Index("ix_entity_corr_org_score", "organization_id", "correlation_score"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True
    )
    left_entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    right_entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    left_entity_key: Mapped[str] = mapped_column(String(160), nullable=False)
    right_entity_key: Mapped[str] = mapped_column(String(160), nullable=False)
    left_entity_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    right_entity_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    left_label_snapshot: Mapped[str] = mapped_column(Text, nullable=False)
    right_label_snapshot: Mapped[str] = mapped_column(Text, nullable=False)
    relation_type: Mapped[str] = mapped_column(String(32), nullable=False)
    correlation_score: Mapped[float] = mapped_column(Float, nullable=False)
    match_reasons: Mapped[dict[str, object]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    provenance_refs: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    review_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="auto_detected", server_default=text("'auto_detected'")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32), nullable=False, default="hypothesis", server_default=text("'hypothesis'")
    )
    detector_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="m29.1", server_default=text("'m29.1'")
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EntityCorrelationRun(Base):
    """Execution audit row for M29 cross-entity correlation runs (hybrid RLS)."""

    __tablename__ = "entity_correlation_runs"
    __table_args__ = (
        CheckConstraint("scope IN ('org', 'all')", name="scope_valid"),
        CheckConstraint("status IN ('ok', 'error')", name="status_valid"),
        CheckConstraint("entities_scanned >= 0", name="entities_scanned_nn"),
        CheckConstraint("links_created >= 0", name="links_created_nn"),
        CheckConstraint("links_updated >= 0", name="links_updated_nn"),
        CheckConstraint("direct_links_found >= 0", name="direct_links_nn"),
        CheckConstraint("derived_links_found >= 0", name="derived_links_nn"),
        CheckConstraint("duration_ms >= 0", name="duration_ms_nn"),
        Index("ix_entity_corr_runs_org_started", "organization_id", "started_at"),
        Index("ix_entity_corr_runs_status", "status"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True
    )
    triggered_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    entities_scanned: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    links_created: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    links_updated: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    direct_links_found: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    derived_links_found: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    duration_ms: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AIProviderConfig(TimestampMixin, Base):
    """Org-private AI provider & local LLM configuration (M39)."""

    __tablename__ = "ai_provider_configs"
    __table_args__ = (
        CheckConstraint(
            "provider_key IN ('offline_deterministic', 'ollama_local', "
            "'openai_compatible_local', 'external_openai_compatible')",
            name="provider_key_valid",
        ),
        CheckConstraint("btrim(display_name) <> ''", name="display_name_not_blank"),
        CheckConstraint(
            "execution_mode IN ('offline_local', 'local_loopback', 'external_api')",
            name="exec_mode_valid",
        ),
        CheckConstraint("auth_mode IN ('none', 'bearer_env')", name="auth_mode_valid"),
        CheckConstraint(
            "secret_env_var_name IS NULL OR secret_env_var_name ~ '^[A-Z][A-Z0-9_]{2,63}$'",
            name="env_var_format",
        ),
        CheckConstraint("timeout_seconds >= 1 AND timeout_seconds <= 120", name="timeout_range"),
        CheckConstraint(
            "max_input_chars >= 500 AND max_input_chars <= 32000", name="max_input_range"
        ),
        CheckConstraint(
            "max_output_tokens >= 64 AND max_output_tokens <= 4096", name="max_output_range"
        ),
        CheckConstraint(
            "last_health_status IN ('healthy', 'unavailable', 'disabled', "
            "'misconfigured', 'unknown')",
            name="health_status_valid",
        ),
        Index("uq_ai_provider_org_key", "organization_id", "provider_key", unique=True),
        Index("ix_ai_provider_org_enabled", "organization_id", "is_enabled"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    provider_key: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    execution_mode: Mapped[str] = mapped_column(String(24), nullable=False)
    base_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    default_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    auth_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="none", server_default=text("'none'")
    )
    secret_env_var_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    is_default: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    timeout_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=25, server_default=text("25")
    )
    max_input_chars: Mapped[int] = mapped_column(
        Integer, nullable=False, default=8000, server_default=text("8000")
    )
    max_output_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, default=512, server_default=text("512")
    )
    allow_confidential_tlp: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    privacy_notice: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_health_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    last_health_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error_summary: Mapped[str | None] = mapped_column(String(240), nullable=True)
    updated_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class AIAssistantRun(TimestampMixin, Base):
    """Org-private AI Research Assistant draft & provenance audit trail (M38)."""

    __tablename__ = "ai_assistant_runs"
    __table_args__ = (
        CheckConstraint(
            "task_type IN ('explain_context', 'summarize_intel', 'extract_iocs', "
            "'draft_attack_mapping', 'draft_report_section')",
            name="task_type_valid",
        ),
        CheckConstraint(
            "execution_mode IN ('offline_local', 'local_loopback', 'external_api')",
            name="exec_mode_valid",
        ),
        CheckConstraint(
            "source_entity_type IN ('none', 'intel_item', 'certin_advisory', 'ioc', "
            "'threat_actor', 'malware', 'campaign', 'vulnerability', 'hunt_case', 'report')",
            name="source_entity_valid",
        ),
        CheckConstraint(
            "input_classification IN ('tlp_clear', 'tlp_green', 'tlp_amber', "
            "'tlp_amber_strict', 'tlp_red', 'unclassified')",
            name="tlp_valid",
        ),
        CheckConstraint("input_sha256 ~ '^[0-9a-f]{64}$'", name="input_sha256_hex"),
        CheckConstraint("input_char_count >= 0", name="input_chars_nn"),
        CheckConstraint(
            "status IN ('completed', 'fallback_offline', 'unavailable', 'disabled', "
            "'privacy_blocked', 'error')",
            name="status_valid",
        ),
        CheckConstraint(
            "epistemic_label IN ('hypothesis', 'analyst_assessment')",
            name="epistemic_valid",
        ),
        CheckConstraint(
            "review_status IN ('draft_unreviewed', 'accepted_as_assessment', 'rejected')",
            name="review_status_valid",
        ),
        CheckConstraint("duration_ms >= 0", name="duration_ms_nn"),
        Index("ix_ai_runs_org_created", "organization_id", "created_at"),
        Index("ix_ai_runs_org_review", "organization_id", "review_status"),
        Index("ix_ai_runs_source_entity", "source_entity_type", "source_entity_id"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    requested_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    task_type: Mapped[str] = mapped_column(String(40), nullable=False)
    provider_key: Mapped[str] = mapped_column(String(64), nullable=False)
    execution_mode: Mapped[str] = mapped_column(String(24), nullable=False)
    model_used: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_entity_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="none", server_default=text("'none'")
    )
    source_entity_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    source_citations: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    input_classification: Mapped[str] = mapped_column(
        String(24), nullable=False, default="tlp_amber", server_default=text("'tlp_amber'")
    )
    input_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    input_preview: Mapped[str | None] = mapped_column(String(500), nullable=True)
    input_char_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    external_data_confirmed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    output_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    structured_output: Mapped[dict[str, object]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32), nullable=False, default="hypothesis", server_default=text("'hypothesis'")
    )
    is_ai_generated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    review_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="draft_unreviewed",
        server_default=text("'draft_unreviewed'"),
    )
    reviewed_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    prompt_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    token_usage_json: Mapped[dict[str, object] | None] = mapped_column(JSONB, nullable=True)
    fallback_reason: Mapped[str | None] = mapped_column(String(240), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(240), nullable=True)


class AIModelRegistry(TimestampMixin, Base):
    """Org-private AI model registry (v1.2.1 AI Provider Foundation)."""

    __tablename__ = "ai_model_registry"
    __table_args__ = (
        CheckConstraint(
            "provider_type IN ('offline_deterministic', 'ollama_local', "
            "'llamacpp_local', 'openai_compatible_local', 'external')",
            name="provider_type_valid",
        ),
        CheckConstraint("btrim(model_name) <> ''", name="model_name_not_blank"),
        Index(
            "uq_ai_model_registry_org_provider_model",
            "organization_id",
            "provider_type",
            "model_name",
            unique=True,
        ),
        Index("ix_ai_model_registry_org_enabled", "organization_id", "enabled"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    provider_type: Mapped[str] = mapped_column(String(32), nullable=False)
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    license_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    quantization: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_local: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class TaxiiConnection(TimestampMixin, Base):
    """Org-private TAXII 2.1 collection polling configuration (M41)."""

    __tablename__ = "taxii_connections"
    __table_args__ = (
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        CheckConstraint("btrim(api_root_url) <> ''", name="url_not_blank"),
        CheckConstraint("btrim(collection_id) <> ''", name="collection_not_blank"),
        CheckConstraint("auth_mode IN ('none', 'basic_env', 'bearer_env')", name="auth_mode_valid"),
        CheckConstraint(
            "secret_env_var_name IS NULL OR secret_env_var_name ~ '^[A-Z][A-Z0-9_]{2,63}$'",
            name="env_var_format",
        ),
        CheckConstraint(
            "poll_interval_minutes >= 15 AND poll_interval_minutes <= 10080",
            name="poll_interval_range",
        ),
        CheckConstraint(
            "last_status IN ('never', 'ok', 'error', 'disabled')",
            name="last_status_valid",
        ),
        Index("uq_taxii_conn_org_name", "organization_id", "name", unique=True),
        Index("ix_taxii_conn_org_enabled", "organization_id", "is_enabled"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    api_root_url: Mapped[str] = mapped_column(Text, nullable=False)
    collection_id: Mapped[str] = mapped_column(String(128), nullable=False)
    auth_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="none", server_default=text("'none'")
    )
    secret_env_var_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    poll_interval_minutes: Mapped[int] = mapped_column(
        Integer, nullable=False, default=60, server_default=text("60")
    )
    last_added_after: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="never", server_default=text("'never'")
    )
    last_polled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_summary: Mapped[str | None] = mapped_column(String(240), nullable=True)
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class StixExchangeRun(Base):
    """Org-private STIX 2.1 import/export and TAXII poll audit row (M40-M41)."""

    __tablename__ = "stix_exchange_runs"
    __table_args__ = (
        CheckConstraint("direction IN ('import', 'export', 'taxii_poll')", name="direction_valid"),
        CheckConstraint("status IN ('ok', 'partial', 'error')", name="status_valid"),
        CheckConstraint("objects_total >= 0", name="objects_total_nn"),
        CheckConstraint("objects_imported >= 0", name="objects_imported_nn"),
        CheckConstraint("objects_skipped >= 0", name="objects_skipped_nn"),
        CheckConstraint("objects_exported >= 0", name="objects_exported_nn"),
        Index("ix_stix_runs_org_created", "organization_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    direction: Mapped[str] = mapped_column(String(24), nullable=False)
    connection_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("taxii_connections.id", ondelete="SET NULL"),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    objects_total: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    objects_imported: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    objects_skipped: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    objects_exported: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    bundle_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    error_summary: Mapped[str | None] = mapped_column(String(240), nullable=True)
    triggered_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class NotificationRule(TimestampMixin, Base):
    """Org-private notification alert rule (M43)."""

    __tablename__ = "notification_rules"
    __table_args__ = (
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        CheckConstraint(
            "event_type IN ('critical_certin', 'kev_vuln', 'high_risk_ioc', "
            "'failing_source', 'ai_draft_pending', 'stix_poll_error', 'correlation_confirmed')",
            name="event_type_valid",
        ),
        CheckConstraint(
            "min_severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="min_severity_valid",
        ),
        CheckConstraint("channel IN ('in_app', 'webhook_env')", name="channel_valid"),
        CheckConstraint(
            "secret_env_var_name IS NULL OR secret_env_var_name ~ '^[A-Z][A-Z0-9_]{2,63}$'",
            name="env_var_format",
        ),
        Index("uq_notif_rules_org_name", "organization_id", "name", unique=True),
        Index("ix_notif_rules_org_enabled_event", "organization_id", "is_enabled", "event_type"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    min_severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default="high", server_default=text("'high'")
    )
    channel: Mapped[str] = mapped_column(
        String(24), nullable=False, default="in_app", server_default=text("'in_app'")
    )
    webhook_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    secret_env_var_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class Notification(Base):
    """Org-private in-app or webhook notification record (M43)."""

    __tablename__ = "notifications"
    __table_args__ = (
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint("btrim(message) <> ''", name="message_not_blank"),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="severity_valid",
        ),
        CheckConstraint(
            "delivery_status IN ('in_app_unread', 'in_app_read', 'webhook_sent', 'webhook_failed')",
            name="delivery_status_valid",
        ),
        Index("ix_notif_org_status_created", "organization_id", "delivery_status", "created_at"),
        Index("ix_notif_org_created", "organization_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("notification_rules.id", ondelete="SET NULL"),
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    entity_type: Mapped[str | None] = mapped_column(String(48), nullable=True)
    entity_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    delivery_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="in_app_unread", server_default=text("'in_app_unread'")
    )
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    read_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DetectionRule(TimestampMixin, Base):
    """Org-private detection rule library (YARA/Sigma/Snort/Suricata/KQL) (M46)."""

    __tablename__ = "detection_rules"
    __table_args__ = (
        CheckConstraint("btrim(rule_code) <> ''", name="rule_code_not_blank"),
        CheckConstraint("btrim(title) <> ''", name="title_not_blank"),
        CheckConstraint("btrim(rule_content) <> ''", name="content_not_blank"),
        CheckConstraint("char_length(rule_content) <= 32000", name="content_max_len"),
        CheckConstraint(
            "rule_format IN ('yara', 'sigma', 'snort', 'kql_hunt', 'suricata')",
            name="format_valid",
        ),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="severity_valid",
        ),
        CheckConstraint(
            "status IN ('draft', 'reviewed', 'active', 'deprecated')",
            name="status_valid",
        ),
        CheckConstraint(
            "epistemic_label IN ('analyst_draft', 'tested_detection')",
            name="epistemic_valid",
        ),
        CheckConstraint(
            "tlp IN ('tlp_clear', 'tlp_green', 'tlp_amber', 'tlp_amber_strict', 'tlp_red')",
            name="tlp_valid",
        ),
        CheckConstraint(
            "linked_entity_type IN ('none', 'malware', 'campaign', 'hunt_case', "
            "'report', 'threat_actor', 'vulnerability')",
            name="linked_entity_valid",
        ),
        Index("uq_detection_rules_org_code", "organization_id", "rule_code", unique=True),
        Index("ix_detection_rules_org_fmt_status", "organization_id", "rule_format", "status"),
        Index(
            "ix_detection_rules_org_linked",
            "organization_id",
            "linked_entity_type",
            "linked_entity_id",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=text("gen_random_uuid()"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    rule_format: Mapped[str] = mapped_column(String(24), nullable=False)
    rule_content: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default="medium", server_default=text("'medium'")
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="draft", server_default=text("'draft'")
    )
    epistemic_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="analyst_draft",
        server_default=text("'analyst_draft'"),
    )
    tlp: Mapped[str] = mapped_column(
        String(24), nullable=False, default="tlp_amber", server_default=text("'tlp_amber'")
    )
    mitre_technique_ids: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    linked_entity_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="none", server_default=text("'none'")
    )
    linked_entity_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    author_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class IntelRequirement(TimestampMixin, Base):
    """M48 — Priority Intelligence Requirements (PIR) & Requests for Information (RFI)."""

    __tablename__ = "intel_requirements"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "requirement_code",
            name="uq_intel_requirements_org_code",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=func.gen_random_uuid(),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    requirement_code: Mapped[str] = mapped_column(String(32), nullable=False)
    requirement_type: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pir", server_default="pir"
    )
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    question: Mapped[str] = mapped_column(Text, nullable=False)
    priority: Mapped[str] = mapped_column(
        String(16), nullable=False, default="high", server_default="high"
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="open", server_default="open"
    )
    requester_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    sector_focus: Mapped[str | None] = mapped_column(String(120), nullable=True)
    answer_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    geo_tier: Mapped[str] = mapped_column(
        String(20), nullable=False, default="P3_GLOBAL", server_default=text("'P3_GLOBAL'")
    )
    linked_hunt_case_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("hunt_cases.id", ondelete="SET NULL"),
        nullable=True,
    )
    linked_report_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("threat_reports.id", ondelete="SET NULL"),
        nullable=True,
    )
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    answered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )


class InvestigationPlaybook(TimestampMixin, Base):
    """M49 — Investigation playbooks and zero-budget artifact workflows."""

    __tablename__ = "investigation_playbooks"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "playbook_code",
            name="uq_investigation_playbooks_org_code",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=func.gen_random_uuid(),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    playbook_code: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(32), nullable=False)
    category: Mapped[str] = mapped_column(
        String(32), nullable=False, default="artifact_workflow", server_default="artifact_workflow"
    )
    goal: Mapped[str] = mapped_column(Text, nullable=False)
    steps: Mapped[list[dict[str, object]]] = mapped_column(JSONB, nullable=False, default=list)
    is_preset: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )


class PlaybookRun(TimestampMixin, Base):
    """M49 — Execution instance of an investigation playbook against a target artifact."""

    __tablename__ = "playbook_runs"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=func.gen_random_uuid(),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    playbook_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("investigation_playbooks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_value: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="in_progress", server_default="in_progress"
    )
    completed_steps: Mapped[list[int]] = mapped_column(JSONB, nullable=False, default=list)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OrgAsset(TimestampMixin, Base):
    """M50 — Organization crown-jewel & attack-surface asset watchlist."""

    __tablename__ = "org_assets"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "asset_type",
            "normalized_value",
            name="uq_org_assets_org_type_norm",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=func.gen_random_uuid(),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    asset_code: Mapped[str] = mapped_column(String(32), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(24), nullable=False)
    value: Mapped[str] = mapped_column(String(255), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(255), nullable=False)
    criticality: Mapped[str] = mapped_column(
        String(24), nullable=False, default="high", server_default="high"
    )
    geo_tier: Mapped[str] = mapped_column(
        String(20), nullable=False, default="P3_GLOBAL", server_default=text("'P3_GLOBAL'")
    )
    owner_team: Mapped[str | None] = mapped_column(String(120), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )


class ShiftHandover(TimestampMixin, Base):
    """M51 — Shift handover & executive sitrep log with immutable sign-off."""

    __tablename__ = "shift_handovers"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "handover_code",
            name="uq_shift_handovers_org_code",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
        server_default=func.gen_random_uuid(),
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    handover_code: Mapped[str] = mapped_column(String(32), nullable=False)
    report_period: Mapped[str] = mapped_column(
        String(16), nullable=False, default="shift", server_default="shift"
    )
    shift_label: Mapped[str] = mapped_column(String(120), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    top_themes: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    top_cves: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    top_malware: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    top_actors: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    open_actions: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    recommended_focus: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    metrics_snapshot: Mapped[dict[str, int]] = mapped_column(JSONB, nullable=False, default=dict)
    carried_over_from_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("shift_handovers.id", ondelete="SET NULL"),
        nullable=True,
    )
    geo_tier_summary: Mapped[dict[str, int]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="draft", server_default="draft"
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    signed_off_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    signed_off_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class HuntQueueItem(TimestampMixin, Base):
    """P3.5 — Threat Hunting Room v2 triage queue item."""

    __tablename__ = "hunt_queue_items"
    __table_args__ = (
        UniqueConstraint("organization_id", "queue_code", name="uq_hunt_queue_items_org_code"),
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
        index=True,
    )
    queue_code: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(32), nullable=False)
    artifact_value: Mapped[str] = mapped_column(String(255), nullable=False)
    source_ref: Mapped[str | None] = mapped_column(String(160), nullable=True)
    priority: Mapped[str] = mapped_column(
        String(16), nullable=False, default="high", server_default="high"
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="queued", server_default="queued"
    )
    hypothesis: Mapped[str | None] = mapped_column(Text, nullable=True)
    promoted_case_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_cases.id", ondelete="SET NULL"), nullable=True
    )
    assigned_to_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class HuntInternalSearch(TimestampMixin, Base):
    """P3.5 — Logged SIEM/EDR/Proxy/Firewall/DNS/Email search against a hunt case."""

    __tablename__ = "hunt_internal_searches"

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
        index=True,
    )
    hunt_case_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("hunt_cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    platform: Mapped[str] = mapped_column(String(32), nullable=False)
    query_text: Mapped[str] = mapped_column(Text, nullable=False)
    time_window: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    finding_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    executed_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class HuntCaseDecision(TimestampMixin, Base):
    """P3.5 — Structured verdict & escalation decision for a hunt case."""

    __tablename__ = "hunt_case_decisions"
    __table_args__ = (UniqueConstraint("hunt_case_id", name="uq_hunt_case_decisions_case_id"),)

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
        index=True,
    )
    hunt_case_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("hunt_cases.id", ondelete="CASCADE"), nullable=False
    )
    verdict: Mapped[str] = mapped_column(String(24), nullable=False)
    confidence: Mapped[str] = mapped_column(
        String(16), nullable=False, default="medium", server_default="medium"
    )
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_actions: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    escalated_to_ir: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    decided_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AIPrivacyPolicy(TimestampMixin, Base):
    """v1.2.2 — Org-private AI egress & TLP privacy policy (FORCE ROW LEVEL SECURITY)."""

    __tablename__ = "ai_privacy_policies"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_ai_privacy_policies_org"),)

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
    local_only_mode: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    allow_amber_external: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    updated_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )


class CustomRole(TimestampMixin, Base):
    """Section 17 — Org-scoped configurable role (FORCE ROW LEVEL SECURITY)."""

    __tablename__ = "custom_roles"
    __table_args__ = (
        UniqueConstraint("organization_id", "role_key", name="uq_custom_roles_org_key"),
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
    role_key: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    rank: Mapped[int] = mapped_column(Integer, nullable=False, default=10, server_default="10")
    is_system_starter: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )


class RolePermission(Base):
    """Section 17 — Module × action grant cell for a CustomRole (FORCE RLS)."""

    __tablename__ = "role_permissions"
    __table_args__ = (
        UniqueConstraint(
            "custom_role_id", "module_key", "action_key", name="uq_role_permissions_role_mod_act"
        ),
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
    custom_role_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("custom_roles.id", ondelete="CASCADE"),
        nullable=False,
    )
    module_key: Mapped[str] = mapped_column(String(32), nullable=False)
    action_key: Mapped[str] = mapped_column(String(32), nullable=False)
    allowed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )


class UserPermissionOverride(Base):
    """Section 17 — Per-user grant/revoke override (revoke strictly wins)."""

    __tablename__ = "user_permission_overrides"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "user_id",
            "module_key",
            "action_key",
            name="uq_user_perm_overrides_org_user_mod_act",
        ),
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
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    module_key: Mapped[str] = mapped_column(String(32), nullable=False)
    action_key: Mapped[str] = mapped_column(String(32), nullable=False)
    effect: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    granted_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Team(TimestampMixin, Base):
    """Section 17 — Org-scoped team/group for record sharing (FORCE RLS)."""

    __tablename__ = "teams"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_teams_org_name"),)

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
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )


class TeamMember(Base):
    """Section 17 — Team membership join table (FORCE RLS)."""

    __tablename__ = "team_members"
    __table_args__ = (UniqueConstraint("team_id", "user_id", name="uq_team_members_team_user"),)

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
    team_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("teams.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    team_role: Mapped[str] = mapped_column(
        String(16), nullable=False, default="member", server_default=text("'member'")
    )


class RecordShare(Base):
    """Section 17 — Record-level share ACL for hunt_cases & threat_reports (FORCE RLS)."""

    __tablename__ = "record_shares"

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
    entity_type: Mapped[str] = mapped_column(String(24), nullable=False)
    entity_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    shared_with_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
    )
    shared_with_team_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("teams.id", ondelete="CASCADE"),
        nullable=True,
    )
    access_level: Mapped[str] = mapped_column(
        String(16), nullable=False, default="view", server_default=text("'view'")
    )
    granted_by_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class WatchlistHit(TimestampMixin, Base):
    """v1.3.1 — Deduplicated org-private watchlist exposure hit (FORCE RLS)."""

    __tablename__ = "watchlist_hits"
    __table_args__ = (
        UniqueConstraint("organization_id", "dedup_hash", name="uq_watchlist_hits_org_dedup"),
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
    asset_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("org_assets.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_type: Mapped[str] = mapped_column(String(24), nullable=False)
    source_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    matched_term: Mapped[str] = mapped_column(Text, nullable=False)
    geo_tier: Mapped[str] = mapped_column(
        String(20), nullable=False, default="P3_GLOBAL", server_default=text("'P3_GLOBAL'")
    )
    triage_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="new", server_default=text("'new'")
    )
    assigned_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    linked_hunt_case_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("hunt_cases.id", ondelete="SET NULL"),
        nullable=True,
    )
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class AIConversation(TimestampMixin, Base):
    """M38-M39 persistent analyst chat session (FORCE RLS + owner/visibility scoped)."""

    __tablename__ = "ai_conversations"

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
    default_mode: Mapped[str] = mapped_column(
        String(32), nullable=False, default="intel_search", server_default=text("'intel_search'")
    )
    visibility: Mapped[str] = mapped_column(
        String(24), nullable=False, default="private", server_default=text("'private'")
    )
    is_saved_research: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    linked_hunt_case_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("hunt_cases.id", ondelete="SET NULL"),
        nullable=True,
    )


class AIMessage(Base):
    """M38-M39 message inside a conversational CTI search thread (FORCE RLS)."""

    __tablename__ = "ai_messages"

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
    conversation_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("ai_conversations.id", ondelete="CASCADE"),
        nullable=False,
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    citations_json: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    observed_vs_inferred_json: Mapped[dict[str, object]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    extracted_iocs_json: Mapped[list[dict[str, object]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    provider_used: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_offline_fallback: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    model_knowledge_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    ai_run_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("ai_assistant_runs.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
