from __future__ import annotations

import time
from datetime import UTC, datetime
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.logging import redact_sensitive
from app.db.models import FeedFetchRun, IntelligenceItem, IntelligenceSource
from app.modules.feeds.fetcher import (
    MAX_GOV_ADVISORY_BYTES,
    MAX_RESPONSE_BYTES,
    FeedFetchError,
    fetch_feed_safely,
)
from app.modules.feeds.parsers import FeedParseError, parse_feed_payload
from app.modules.global_feed.classifier import classify_intel_item
from app.modules.processing.normalizer import process_content
from app.modules.security.ssrf import ResolverFn, default_dns_resolver
from app.modules.users.audit import record_audit_event

_MAX_ERROR_LEN = 500


def _safe_error_text(raw: str) -> str:
    redacted = redact_sensitive(raw)
    text = redacted if isinstance(redacted, str) else str(redacted)
    return text.strip()[:_MAX_ERROR_LEN]


def ingest_source(
    db: Session,
    source: IntelligenceSource,
    *,
    actor_user_id: UUID,
    actor_org_id: UUID,
    transport: httpx.BaseTransport | None = None,
    resolver: ResolverFn = default_dns_resolver,
) -> FeedFetchRun:
    """Fetch, validate, parse, and idempotently store items for a single source."""
    started_at = datetime.now(UTC)
    t0 = time.monotonic()

    status = "error"
    http_status: int | None = None
    items_fetched = 0
    items_created = 0
    items_skipped = 0
    error_message: str | None = None

    try:
        byte_cap = (
            MAX_GOV_ADVISORY_BYTES if source.category == "cert_advisory" else MAX_RESPONSE_BYTES
        )
        fetched = fetch_feed_safely(
            source.url,
            transport=transport,
            resolver=resolver,
            max_bytes=byte_cap,
        )
        http_status = fetched.http_status
        parsed = parse_feed_payload(
            fetched.body,
            source_url=fetched.final_url,
            source_type=source.source_type,
            content_type=fetched.content_type,
        )
        items_fetched = len(parsed)

        # Query existing canonical URLs for this source once for idempotent dedup
        existing_urls = set(
            db.execute(
                select(IntelligenceItem.canonical_url).where(
                    IntelligenceItem.source_id == source.id
                )
            )
            .scalars()
            .all()
        )

        collected_at = datetime.now(UTC)
        seen_in_batch: set[str] = set()
        for item in parsed:
            if item.canonical_url in existing_urls or item.canonical_url in seen_in_batch:
                items_skipped += 1
                continue
            seen_in_batch.add(item.canonical_url)
            classified = classify_intel_item(
                title=item.title,
                summary=item.summary,
                raw_categories=item.raw_categories,
            )
            intel_item = IntelligenceItem(
                organization_id=source.organization_id,
                source_id=source.id,
                source_name_snapshot=source.name,
                external_id=item.external_id,
                canonical_url=item.canonical_url,
                title=item.title,
                summary=item.summary,
                raw_categories=item.raw_categories,
                published_at=item.published_at,
                collected_at=collected_at,
                content_hash=item.content_hash,
                epistemic_label="source_claim",
                region=source.region,
                category=source.category,
                threat_type=classified.threat_type,
                severity_hint=classified.severity_hint,
                cve_ids=classified.cve_ids,
                triage_status="new",
            )
            try:
                proc = process_content(item.title, item.summary)
                intel_item.normalized_title = proc.normalized_title
                intel_item.cleaned_text = proc.cleaned_text
                intel_item.normalized_fingerprint = proc.normalized_fingerprint
                intel_item.extracted_iocs = proc.extracted_iocs
                intel_item.mitre_techniques = proc.mitre_techniques
                intel_item.word_count = proc.word_count
                intel_item.cve_ids = sorted({*classified.cve_ids, *proc.cve_ids})
                intel_item.processing_status = "processed"
                intel_item.processor_version = proc.processor_version
                intel_item.processed_at = collected_at
            except Exception:
                intel_item.processing_status = "failed"
            db.add(intel_item)
            items_created += 1

        status = "ok"
    except FeedFetchError as exc:
        status = exc.status_kind
        http_status = exc.http_status
        error_message = _safe_error_text(str(exc))
    except FeedParseError as exc:
        status = "error"
        error_message = _safe_error_text(str(exc))

    finished_at = datetime.now(UTC)
    duration_ms = max(0, int((time.monotonic() - t0) * 1000))

    # Map ssrf_blocked to 'error' on intelligence_sources.last_status
    source.last_fetched_at = finished_at
    if status == "rate_limited":
        source.last_status = "rate_limited"
    elif status == "ok":
        source.last_status = "ok"
    else:
        source.last_status = "error"
    source.last_error = error_message

    run = FeedFetchRun(
        organization_id=source.organization_id,
        source_id=source.id,
        triggered_by_user_id=actor_user_id,
        status=status,
        http_status=http_status,
        items_fetched=items_fetched,
        items_created=items_created,
        items_skipped=items_skipped,
        duration_ms=duration_ms,
        error_message=error_message,
        started_at=started_at,
        finished_at=finished_at,
    )
    db.add(run)
    db.flush()

    audit_action = "feed.fetch_completed" if status == "ok" else "feed.fetch_failed"
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action=audit_action,
        target_type="intelligence_source",
        target_id=str(source.id),
        details={
            "source_name": source.name,
            "status": status,
            "http_status": http_status,
            "items_fetched": items_fetched,
            "items_created": items_created,
            "items_skipped": items_skipped,
            "duration_ms": duration_ms,
            "error": error_message,
        },
    )
    db.commit()
    db.refresh(run)
    return run
