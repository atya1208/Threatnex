from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict

from app.db.models import IntelligenceSource, User, UserSession
from app.modules.auth.dependencies import get_current_session
from app.modules.users.rbac import Permission, require_permission

ALLOWED_REFRESH_HOURS: tuple[int, ...] = (6, 24, 48)

router = APIRouter(prefix="/feeds/scheduler", tags=["Feed Auto-Refresh Scheduler"])


def classify_source_health(source: Any, *, now: datetime | None = None) -> str:
    """Return clean human-readable feed status: Live, Stale, Blocked, or Never fetched."""
    last_status = str(getattr(source, "last_status", "never_fetched") or "never_fetched").lower()
    last_error = str(getattr(source, "last_error", "") or "").lower()
    if last_status == "error" and any(
        tok in last_error for tok in ("cloudflare", "403", "forbidden", "blocked", "waf", "timeout")
    ):
        return "Blocked"
    if last_status == "rate_limited":
        return "Blocked"
    if last_status == "error":
        return "Blocked"

    last_fetched = getattr(source, "last_fetched_at", None)
    if last_fetched is None or last_status == "never_fetched":
        return "Never fetched"

    ref_now = now or datetime.now(UTC)
    aware = last_fetched if last_fetched.tzinfo is not None else last_fetched.replace(tzinfo=UTC)
    poll_mins = int(getattr(source, "poll_interval_minutes", 1440) or 1440)
    stale_after = timedelta(minutes=max(poll_mins * 2, 360))
    if ref_now - aware > stale_after:
        return "Stale"
    return "Live"


class SchedulerIntervalState:
    """Lightweight in-process scheduler state (zero Redis/Celery required)."""

    def __init__(self, default_hours: int = 24) -> None:
        self.interval_hours: int = default_hours if default_hours in ALLOWED_REFRESH_HOURS else 24
        self.enabled: bool = True
        self.last_run_at: datetime | None = None
        self.last_counts: dict[str, int] = {"live": 0, "stale": 0, "blocked": 0}

    def configure(self, *, interval_hours: int | None = None, enabled: bool | None = None) -> None:
        if interval_hours is not None:
            if interval_hours not in ALLOWED_REFRESH_HOURS:
                raise ValueError(f"interval_hours must be one of {ALLOWED_REFRESH_HOURS}.")
            self.interval_hours = interval_hours
        if enabled is not None:
            self.enabled = enabled

    def snapshot(self) -> dict[str, Any]:
        next_run = (
            (self.last_run_at + timedelta(hours=self.interval_hours))
            .astimezone(UTC)
            .isoformat()
            .replace("+00:00", "Z")
            if self.last_run_at is not None
            else None
        )
        return {
            "enabled": self.enabled,
            "interval_hours": self.interval_hours,
            "allowed_intervals_hours": list(ALLOWED_REFRESH_HOURS),
            "last_run_at": (
                self.last_run_at.astimezone(UTC).isoformat().replace("+00:00", "Z")
                if self.last_run_at is not None
                else None
            ),
            "next_run_at": next_run,
            "last_counts": dict(self.last_counts),
        }


scheduler_state = SchedulerIntervalState(default_hours=24)


class UpdateSchedulerConfigRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    interval_hours: int | None = None
    enabled: bool | None = None


def summarize_source_statuses(sources: list[IntelligenceSource]) -> dict[str, int]:
    counts = {"live": 0, "stale": 0, "blocked": 0, "never_fetched": 0}
    for src in sources:
        label = classify_source_health(src)
        if label == "Live":
            counts["live"] += 1
        elif label == "Stale":
            counts["stale"] += 1
        elif label == "Blocked":
            counts["blocked"] += 1
        else:
            counts["never_fetched"] += 1
    return counts


@router.get("/status")
def get_auto_scheduler_status(
    _auth: tuple[UserSession, User] = Depends(get_current_session),  # noqa: B008
    window_hours: int = Query(default=24),
) -> dict[str, Any]:
    snap = scheduler_state.snapshot()
    snap["requested_window_hours"] = (
        window_hours if window_hours in ALLOWED_REFRESH_HOURS else snap["interval_hours"]
    )
    return snap


@router.patch("/config")
def update_auto_scheduler_config(
    payload: UpdateSchedulerConfigRequest,
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
) -> dict[str, Any]:
    try:
        scheduler_state.configure(
            interval_hours=payload.interval_hours,
            enabled=payload.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return scheduler_state.snapshot()
