from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from app.db.models import CertInAdvisory, IntelligenceItem
from app.modules.search.query import (
    compute_matched_terms_and_score,
    extract_query_terms,
    is_postgresql_session,
)
from app.modules.search.schemas import (
    SearchFacetCounts,
    SearchRecordType,
    SearchSort,
    UnifiedSearchResponse,
    UnifiedSearchResultItem,
)

_MAX_FETCH_PER_TABLE = 250


def _ts_key(value: str | None, fallback: str) -> datetime:
    raw = value or fallback
    iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    dt = datetime.fromisoformat(iso)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _matches_fallback_query(
    terms: list[str],
    *,
    title: str,
    summary: str | None,
    extra: str,
) -> bool:
    if not terms:
        return True
    haystack = f"{title} {summary or ''} {extra}".lower()
    return any(t.lower() in haystack for t in terms)


def run_unified_search(
    db: Session,
    *,
    organization_id: UUID,
    q: str | None = None,
    record_type: SearchRecordType = "all",
    source_id: UUID | None = None,
    region: str | None = None,
    category: str | None = None,
    threat_type: str | None = None,
    severity: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    sort: SearchSort = "relevance",
    limit: int = 25,
    offset: int = 0,
) -> UnifiedSearchResponse:
    """Execute a 100% parameterized unified search across M12/M14 items and M13 advisories."""
    cleaned_q = q.strip() if q and q.strip() else None
    terms = extract_query_terms(cleaned_q)
    use_pg_fts = is_postgresql_session(db) and cleaned_q is not None
    engine_label = "postgresql_fts" if use_pg_fts else "parameterized_fallback"

    results: list[UnifiedSearchResultItem] = []

    # 1. Search intelligence_items (M12/M14)
    if record_type in ("all", "intel_item"):
        item_conds = [
            or_(
                IntelligenceItem.organization_id.is_(None),
                IntelligenceItem.organization_id == organization_id,
            )
        ]
        if source_id is not None:
            item_conds.append(IntelligenceItem.source_id == source_id)
        if region is not None and region.strip():
            item_conds.append(func.lower(IntelligenceItem.region) == region.strip().lower())
        if category is not None and category.strip():
            item_conds.append(IntelligenceItem.category == category.strip())
        if threat_type is not None and threat_type.strip():
            item_conds.append(IntelligenceItem.threat_type == threat_type.strip())
        if severity is not None and severity.strip():
            item_conds.append(IntelligenceItem.severity_hint == severity.strip())
        if date_from is not None:
            item_conds.append(
                func.coalesce(IntelligenceItem.published_at, IntelligenceItem.collected_at)
                >= date_from
            )
        if date_to is not None:
            item_conds.append(
                func.coalesce(IntelligenceItem.published_at, IntelligenceItem.collected_at)
                <= date_to
            )

        if use_pg_fts and cleaned_q is not None:
            vec = func.to_tsvector(
                "english",
                func.coalesce(IntelligenceItem.title, "")
                + " "
                + func.coalesce(IntelligenceItem.summary, "")
                + " "
                + func.coalesce(IntelligenceItem.source_name_snapshot, ""),
            )
            tsq = func.websearch_to_tsquery("english", cleaned_q)
            cve_match = func.upper(cast(IntelligenceItem.cve_ids, String)).like(
                f"%{cleaned_q.upper()}%"
            )
            item_conds.append(or_(vec.op("@@")(tsq), cve_match))
            rank_expr = func.ts_rank_cd(vec, tsq)
            item_rows = db.execute(
                select(IntelligenceItem, rank_expr.label("fts_rank"))
                .where(*item_conds)
                .limit(_MAX_FETCH_PER_TABLE)
            ).all()
            for item, fts_rank in item_rows:
                matched, _ = compute_matched_terms_and_score(
                    terms,
                    title=item.title,
                    summary=item.summary,
                    extra_text=" ".join([item.source_name_snapshot, *list(item.cve_ids or [])]),
                )
                results.append(
                    UnifiedSearchResultItem(
                        record_type="intel_item",
                        id=str(item.id),
                        title=item.title,
                        summary=item.summary,
                        source_name=item.source_name_snapshot,
                        original_url=item.canonical_url,
                        region=item.region,
                        category=item.category,
                        threat_type=item.threat_type,
                        severity=item.severity_hint,
                        cve_ids=list(item.cve_ids or []),
                        published_at=item.published_at.isoformat() if item.published_at else None,
                        collected_at=item.collected_at.isoformat(),
                        epistemic_label=item.epistemic_label,
                        relevance_score=round(float(fts_rank or 0.0), 4),
                        matched_terms=matched,
                    )
                )
        else:
            if cleaned_q is not None:
                like_pat = f"%{cleaned_q.lower()}%"
                item_conds.append(
                    or_(
                        func.lower(IntelligenceItem.title).like(like_pat),
                        func.lower(func.coalesce(IntelligenceItem.summary, "")).like(like_pat),
                        func.lower(IntelligenceItem.source_name_snapshot).like(like_pat),
                        func.upper(cast(IntelligenceItem.cve_ids, String)).like(
                            f"%{cleaned_q.upper()}%"
                        ),
                    )
                )
            item_objs = (
                db.execute(select(IntelligenceItem).where(*item_conds).limit(_MAX_FETCH_PER_TABLE))
                .scalars()
                .all()
            )
            for item in item_objs:
                extra = " ".join([item.source_name_snapshot, *list(item.cve_ids or [])])
                if not _matches_fallback_query(
                    terms, title=item.title, summary=item.summary, extra=extra
                ):
                    continue
                matched, score = compute_matched_terms_and_score(
                    terms, title=item.title, summary=item.summary, extra_text=extra
                )
                results.append(
                    UnifiedSearchResultItem(
                        record_type="intel_item",
                        id=str(item.id),
                        title=item.title,
                        summary=item.summary,
                        source_name=item.source_name_snapshot,
                        original_url=item.canonical_url,
                        region=item.region,
                        category=item.category,
                        threat_type=item.threat_type,
                        severity=item.severity_hint,
                        cve_ids=list(item.cve_ids or []),
                        published_at=item.published_at.isoformat() if item.published_at else None,
                        collected_at=item.collected_at.isoformat(),
                        epistemic_label=item.epistemic_label,
                        relevance_score=score,
                        matched_terms=matched,
                    )
                )

    # 2. Search certin_advisories (M13)
    if record_type in ("all", "certin_advisory"):
        # Skip CERT-In advisories if user filtered to a non-india region or non-cert category
        skip_certin = (region is not None and region.strip().lower() not in ("", "india")) or (
            category is not None and category.strip() not in ("", "cert_advisory")
        )
        if not skip_certin:
            adv_conds = [
                or_(
                    CertInAdvisory.organization_id.is_(None),
                    CertInAdvisory.organization_id == organization_id,
                )
            ]
            if source_id is not None:
                adv_conds.append(CertInAdvisory.source_id == source_id)
            if severity is not None and severity.strip():
                adv_conds.append(CertInAdvisory.severity == severity.strip())
            if date_from is not None:
                adv_conds.append(
                    func.coalesce(CertInAdvisory.published_at, CertInAdvisory.collected_at)
                    >= date_from
                )
            if date_to is not None:
                adv_conds.append(
                    func.coalesce(CertInAdvisory.published_at, CertInAdvisory.collected_at)
                    <= date_to
                )

            if use_pg_fts and cleaned_q is not None:
                vec = func.to_tsvector(
                    "english",
                    func.coalesce(CertInAdvisory.advisory_id, "")
                    + " "
                    + func.coalesce(CertInAdvisory.title, "")
                    + " "
                    + func.coalesce(CertInAdvisory.summary, ""),
                )
                tsq = func.websearch_to_tsquery("english", cleaned_q)
                cve_match = func.upper(cast(CertInAdvisory.cve_ids, String)).like(
                    f"%{cleaned_q.upper()}%"
                )
                adv_conds.append(or_(vec.op("@@")(tsq), cve_match))
                rank_expr = func.ts_rank_cd(vec, tsq)
                adv_rows = db.execute(
                    select(CertInAdvisory, rank_expr.label("fts_rank"))
                    .where(*adv_conds)
                    .limit(_MAX_FETCH_PER_TABLE)
                ).all()
                for adv, fts_rank in adv_rows:
                    if threat_type and threat_type != "advisory":
                        continue
                    extra = " ".join([adv.advisory_id, *list(adv.cve_ids or [])])
                    matched, _ = compute_matched_terms_and_score(
                        terms, title=adv.title, summary=adv.summary, extra_text=extra
                    )
                    results.append(
                        UnifiedSearchResultItem(
                            record_type="certin_advisory",
                            id=str(adv.id),
                            title=f"{adv.advisory_id}: {adv.title}",
                            summary=adv.summary,
                            source_name="CERT-In",
                            original_url=adv.original_url,
                            region="india",
                            category="cert_advisory",
                            threat_type="advisory",
                            severity=adv.severity,
                            cve_ids=list(adv.cve_ids or []),
                            published_at=adv.published_at.isoformat() if adv.published_at else None,
                            collected_at=adv.collected_at.isoformat(),
                            epistemic_label=adv.epistemic_label,
                            relevance_score=round(float(fts_rank or 0.0), 4),
                            matched_terms=matched,
                        )
                    )
            else:
                if cleaned_q is not None:
                    like_pat = f"%{cleaned_q.lower()}%"
                    adv_conds.append(
                        or_(
                            func.lower(CertInAdvisory.advisory_id).like(like_pat),
                            func.lower(CertInAdvisory.title).like(like_pat),
                            func.lower(func.coalesce(CertInAdvisory.summary, "")).like(like_pat),
                            func.upper(cast(CertInAdvisory.cve_ids, String)).like(
                                f"%{cleaned_q.upper()}%"
                            ),
                        )
                    )
                adv_objs = (
                    db.execute(select(CertInAdvisory).where(*adv_conds).limit(_MAX_FETCH_PER_TABLE))
                    .scalars()
                    .all()
                )
                for adv in adv_objs:
                    if threat_type and threat_type != "advisory":
                        continue
                    extra = " ".join([adv.advisory_id, *list(adv.cve_ids or [])])
                    if not _matches_fallback_query(
                        terms, title=adv.title, summary=adv.summary, extra=extra
                    ):
                        continue
                    matched, score = compute_matched_terms_and_score(
                        terms, title=adv.title, summary=adv.summary, extra_text=extra
                    )
                    results.append(
                        UnifiedSearchResultItem(
                            record_type="certin_advisory",
                            id=str(adv.id),
                            title=f"{adv.advisory_id}: {adv.title}",
                            summary=adv.summary,
                            source_name="CERT-In",
                            original_url=adv.original_url,
                            region="india",
                            category="cert_advisory",
                            threat_type="advisory",
                            severity=adv.severity,
                            cve_ids=list(adv.cve_ids or []),
                            published_at=adv.published_at.isoformat() if adv.published_at else None,
                            collected_at=adv.collected_at.isoformat(),
                            epistemic_label=adv.epistemic_label,
                            relevance_score=score,
                            matched_terms=matched,
                        )
                    )

    # Facets computed over full merged result set before pagination
    facets = SearchFacetCounts(
        by_record_type=dict(Counter(r.record_type for r in results)),
        by_region=dict(Counter(r.region for r in results)),
        by_category=dict(Counter(r.category for r in results)),
        by_threat_type=dict(Counter(r.threat_type for r in results)),
        by_severity=dict(Counter(r.severity for r in results)),
    )

    if sort == "oldest":
        results.sort(key=lambda r: _ts_key(r.published_at, r.collected_at))
    elif sort == "newest":
        results.sort(key=lambda r: _ts_key(r.published_at, r.collected_at), reverse=True)
    else:
        results.sort(
            key=lambda r: (r.relevance_score, _ts_key(r.published_at, r.collected_at)),
            reverse=True,
        )

    total = len(results)
    paged = results[offset : offset + limit]

    return UnifiedSearchResponse(
        items=paged,
        total=total,
        limit=limit,
        offset=offset,
        query_text=cleaned_q,
        sort=sort,
        engine=engine_label,
        facets=facets,
    )
