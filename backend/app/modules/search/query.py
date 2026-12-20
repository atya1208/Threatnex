from __future__ import annotations

import re

from sqlalchemy.orm import Session

_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,63}")
_STOPWORDS: frozenset[str] = frozenset({"and", "or", "the", "for", "with", "not", "from", "that"})


def extract_query_terms(raw_query: str | None) -> list[str]:
    """Extract clean, deduplicated alphanumeric/CVE search tokens (safe for highlighting)."""
    if not raw_query or not raw_query.strip():
        return []
    seen: set[str] = set()
    terms: list[str] = []
    for match in _TOKEN_RE.findall(raw_query):
        low = match.lower()
        if low in _STOPWORDS or low in seen:
            continue
        seen.add(low)
        terms.append(match)
        if len(terms) >= 12:
            break
    return terms


def compute_matched_terms_and_score(
    terms: list[str],
    *,
    title: str,
    summary: str | None,
    extra_text: str = "",
) -> tuple[list[str], float]:
    """Compute matched terms and deterministic fallback score (title weighted higher)."""
    if not terms:
        return [], 0.0
    title_low = title.lower()
    body_low = f"{summary or ''} {extra_text}".lower()
    matched: list[str] = []
    score = 0.0
    for term in terms:
        low = term.lower()
        in_title = low in title_low
        in_body = low in body_low
        if in_title or in_body:
            matched.append(term)
            if in_title:
                score += 2.0
            if in_body:
                score += 1.0
    return matched, round(score, 4)


def is_postgresql_session(db: Session) -> bool:
    """Safely detect whether the active SQLAlchemy session binds to PostgreSQL."""
    try:
        bind = db.get_bind()
        if bind is None:
            return False
        dialect = getattr(bind, "dialect", None)
        return getattr(dialect, "name", None) == "postgresql"
    except Exception:
        return False
