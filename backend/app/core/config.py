from __future__ import annotations

from ipaddress import ip_network
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import AliasChoices, Field, SecretStr, ValidationError, field_validator
from pydantic_core import InitErrorDetails
from pydantic_settings import BaseSettings, SettingsConfigDict


def mask_database_url(raw_url: str) -> str:
    """Return a log-safe PostgreSQL URL with username and password credentials redacted."""
    parsed = urlsplit(raw_url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    host_port = f"{host}:{parsed.port}" if parsed.port is not None else host

    if "@" in parsed.netloc:
        userinfo = "***:***" if parsed.password is not None else "***"
        netloc = f"{userinfo}@{host_port}"
    else:
        netloc = host_port

    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme}://{netloc}{parsed.path}{query}"


def sanitize_validation_error(exc: ValidationError) -> ValidationError:
    """Rebuild a Pydantic ValidationError with inputs redacted and hidden.

    Ensures str(exc), repr(exc), exc.errors(), and exc.json() never expose raw
    connection strings, usernames, passwords, or other sensitive config values.
    """
    line_errors: list[InitErrorDetails] = []
    for err in exc.errors(include_input=False):
        detail: dict[str, Any] = {
            "type": err["type"],
            "loc": err["loc"],
            "input": "[REDACTED]",
        }
        ctx = err.get("ctx")
        if ctx:
            detail["ctx"] = ctx
        line_errors.append(detail)  # type: ignore[arg-type]

    return ValidationError.from_exception_data(
        title=exc.title,
        line_errors=line_errors,
        hide_input=True,
    )


def validate_database_url_value(value: Any) -> SecretStr | None:
    """Strictly validate a psycopg 3 PostgreSQL URL without echoing raw input on error."""
    if value is None:
        return None

    if isinstance(value, SecretStr):
        raw = value.get_secret_value().strip()
    elif isinstance(value, str):
        raw = value.strip()
    else:
        raise ValueError("DATABASE_URL must be a valid PostgreSQL connection string.")

    if not raw:
        return None

    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ValueError("DATABASE_URL contains invalid whitespace or control characters.")

    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        raise ValueError("DATABASE_URL has an invalid URI or port format.") from None

    if parsed.scheme != "postgresql+psycopg":
        raise ValueError("DATABASE_URL must use the 'postgresql+psycopg://' dialect for psycopg 3.")
    if parsed.fragment:
        raise ValueError("DATABASE_URL must not contain a URI fragment.")
    if parsed.netloc.count("@") > 1:
        raise ValueError("DATABASE_URL contains unencoded '@' characters in credentials.")
    if "@" in parsed.netloc and not parsed.username:
        raise ValueError("DATABASE_URL must include a valid username before '@'.")
    if not parsed.hostname:
        raise ValueError("DATABASE_URL must include a database hostname.")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("DATABASE_URL port must be between 1 and 65535.")

    db_name = parsed.path.lstrip("/")
    if not db_name or "/" in db_name:
        raise ValueError("DATABASE_URL must specify a valid PostgreSQL database name.")

    return SecretStr(raw)


class Settings(BaseSettings):
    """Typed, fail-closed application and database configuration for THREATNEX."""

    model_config = SettingsConfigDict(
        env_prefix="THREATNEX_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        hide_input_in_errors=True,
    )

    app_name: str = Field(default="THREATNEX", min_length=1, max_length=64)
    app_version: str = Field(default="0.2.2", min_length=1, max_length=32)
    env: Literal["dev", "test", "prod"] = "dev"
    host: str = Field(default="127.0.0.1", min_length=1)
    port: int = Field(default=8000, ge=1024, le=65535)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    cors_origins: str = "http://127.0.0.1:5173,http://localhost:5173"
    # Opt-in comma-separated CIDR allowlist of reverse proxies trusted to set X-Forwarded-For.
    # Empty by default so forwarded headers from direct/untrusted peers are NEVER trusted.
    trusted_proxy_cidrs: str = ""
    # v1.2.2: Global env override to force local-only AI processing (blocks all external egress).
    ai_local_only_mode: bool = False

    # Database configuration (supports standard DATABASE_* and THREATNEX_DATABASE_* env vars)
    database_url: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("DATABASE_URL", "THREATNEX_DATABASE_URL", "database_url"),
    )
    database_pool_size: int = Field(
        default=5,
        ge=1,
        le=50,
        validation_alias=AliasChoices(
            "DATABASE_POOL_SIZE",
            "THREATNEX_DATABASE_POOL_SIZE",
            "database_pool_size",
        ),
    )
    database_max_overflow: int = Field(
        default=5,
        ge=0,
        le=50,
        validation_alias=AliasChoices(
            "DATABASE_MAX_OVERFLOW",
            "THREATNEX_DATABASE_MAX_OVERFLOW",
            "database_max_overflow",
        ),
    )
    database_pool_timeout: int = Field(
        default=10,
        ge=1,
        le=120,
        validation_alias=AliasChoices(
            "DATABASE_POOL_TIMEOUT",
            "THREATNEX_DATABASE_POOL_TIMEOUT",
            "database_pool_timeout",
        ),
    )
    database_pool_recycle: int = Field(
        default=1800,
        ge=60,
        le=86400,
        validation_alias=AliasChoices(
            "DATABASE_POOL_RECYCLE",
            "THREATNEX_DATABASE_POOL_RECYCLE",
            "database_pool_recycle",
        ),
    )
    database_connect_timeout: int = Field(
        default=5,
        ge=1,
        le=60,
        validation_alias=AliasChoices(
            "DATABASE_CONNECT_TIMEOUT",
            "THREATNEX_DATABASE_CONNECT_TIMEOUT",
            "database_connect_timeout",
        ),
    )

    # P0 Feed Retention / 48-hour auto-pruning configuration (0 days disables pruning)
    feed_retention_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "FEED_RETENTION_ENABLED",
            "THREATNEX_FEED_RETENTION_ENABLED",
            "feed_retention_enabled",
        ),
    )
    feed_retention_days: int = Field(
        default=2,
        ge=0,
        le=3650,
        validation_alias=AliasChoices(
            "FEED_RETENTION_DAYS",
            "THREATNEX_FEED_RETENTION_DAYS",
            "feed_retention_days",
        ),
    )
    feed_retention_batch_size: int = Field(
        default=500,
        ge=1,
        le=5000,
        validation_alias=AliasChoices(
            "FEED_RETENTION_BATCH_SIZE",
            "THREATNEX_FEED_RETENTION_BATCH_SIZE",
            "feed_retention_batch_size",
        ),
    )

    # P1 Real OSINT & Shodan enrichment configuration (API keys are server-side SecretStr only)
    shodan_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "SHODAN_API_KEY",
            "THREATNEX_SHODAN_API_KEY",
            "shodan_api_key",
        ),
    )
    enrichment_timeout_seconds: float = Field(
        default=10.0,
        ge=0.5,
        le=60.0,
        validation_alias=AliasChoices(
            "ENRICHMENT_TIMEOUT_SECONDS",
            "THREATNEX_ENRICHMENT_TIMEOUT_SECONDS",
            "enrichment_timeout_seconds",
        ),
    )
    enrichment_max_retries: int = Field(
        default=1,
        ge=0,
        le=5,
        validation_alias=AliasChoices(
            "ENRICHMENT_MAX_RETRIES",
            "THREATNEX_ENRICHMENT_MAX_RETRIES",
            "enrichment_max_retries",
        ),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        try:
            super().__init__(*args, **kwargs)
        except ValidationError as exc:
            raise sanitize_validation_error(exc) from None

    @classmethod
    def model_validate(cls, obj: Any, **kwargs: Any) -> Settings:
        try:
            return super().model_validate(obj, **kwargs)
        except ValidationError as exc:
            raise sanitize_validation_error(exc) from None

    @field_validator("cors_origins")
    @classmethod
    def validate_cors_origins(cls, value: str) -> str:
        origins = [item.strip() for item in value.split(",") if item.strip()]
        if not origins:
            raise ValueError("THREATNEX_CORS_ORIGINS must contain at least one explicit origin.")
        for origin in origins:
            if origin == "*":
                raise ValueError("Wildcard '*' is not allowed in THREATNEX_CORS_ORIGINS.")
            if not (origin.startswith("http://") or origin.startswith("https://")):
                raise ValueError("CORS origin must start with http:// or https://.")
        return ",".join(origins)

    @field_validator("database_url", mode="before")
    @classmethod
    def validate_database_url(cls, value: Any) -> SecretStr | None:
        return validate_database_url_value(value)

    @field_validator("trusted_proxy_cidrs")
    @classmethod
    def validate_trusted_proxy_cidrs(cls, value: str) -> str:
        raw = value.strip()
        if not raw:
            return ""
        normalized: list[str] = []
        for item in raw.split(","):
            entry = item.strip()
            if not entry:
                continue
            # Raises ValueError cleanly on invalid CIDR/IP entries
            net = ip_network(entry, strict=False)
            normalized.append(str(net))
        return ",".join(normalized)

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def database_configured(self) -> bool:
        return self.database_url is not None

    @property
    def masked_database_url(self) -> str | None:
        if self.database_url is None:
            return None
        return mask_database_url(self.database_url.get_secret_value())
