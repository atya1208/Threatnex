from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.db.models import IntelligenceSource


def compute_source_freshness(
    source: IntelligenceSource,
    *,
    now: datetime | None = None,
) -> str:
    """Classify source health honestly: never_fetched | rate_limited | failing | stale | healthy."""
    ref_now = now or datetime.now(UTC)
    if source.last_status == "rate_limited":
        return "rate_limited"
    if source.last_status == "error":
        return "failing"
    if source.last_fetched_at is None or source.last_status == "never_fetched":
        return "never_fetched"
    if source.is_enabled:
        last_dt = (
            source.last_fetched_at
            if source.last_fetched_at.tzinfo is not None
            else source.last_fetched_at.replace(tzinfo=UTC)
        )
        max_age = timedelta(minutes=max(15, source.poll_interval_minutes) * 2)
        if ref_now - last_dt > max_age:
            return "stale"
    return "healthy"


def is_international_source(source: IntelligenceSource) -> bool:
    return source.region.strip().lower() != "india" or source.category != "cert_advisory"
