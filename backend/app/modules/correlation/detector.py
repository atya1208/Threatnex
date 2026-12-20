from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

DETECTOR_VERSION = "m17.1"
NEAR_DUPLICATE_THRESHOLD = 0.65
MITRE_TITLE_JACCARD_THRESHOLD = 0.25

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_IOC_KEYS: tuple[str, ...] = ("ipv4", "domains", "urls", "hashes", "emails")

_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "that",
        "with",
        "from",
        "this",
        "are",
        "was",
        "were",
        "been",
        "have",
        "has",
        "had",
        "not",
        "but",
        "into",
        "over",
        "about",
        "after",
        "before",
        "more",
        "than",
        "also",
        "its",
        "their",
        "can",
        "may",
        "will",
        "could",
        "would",
        "should",
        "via",
        "using",
        "used",
        "new",
        "all",
        "any",
        "our",
        "out",
        "how",
        "why",
        "who",
        "what",
        "when",
        "where",
        "which",
        "being",
        "both",
        "each",
        "few",
        "most",
        "other",
        "some",
        "such",
        "only",
        "own",
        "same",
        "then",
        "there",
        "these",
        "those",
        "under",
        "while",
    }
)


class CorrelatableItem(Protocol):
    id: UUID
    organization_id: UUID | None
    title: str
    summary: str | None
    normalized_title: str | None
    cleaned_text: str | None
    normalized_fingerprint: str | None
    content_hash: str
    cve_ids: list[str]
    extracted_iocs: dict[str, list[str]]
    mitre_techniques: list[str]


@dataclass(frozen=True)
class DetectedCorrelation:
    organization_id: UUID | None
    left_item_id: UUID
    right_item_id: UUID
    relation_type: str
    similarity_score: float
    match_reasons: dict[str, object]
    detector_version: str = DETECTOR_VERSION


def _tokenize(text: str | None) -> frozenset[str]:
    if not text:
        return frozenset()
    return frozenset(tok for tok in _TOKEN_RE.findall(text.lower()) if tok not in _STOPWORDS)


def _jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def _shared_iocs(
    left_raw: dict[str, list[str]] | None,
    right_raw: dict[str, list[str]] | None,
) -> tuple[dict[str, list[str]], int]:
    left = left_raw or {}
    right = right_raw or {}
    shared: dict[str, list[str]] = {}
    total = 0
    for key in _IOC_KEYS:
        lset = {v.strip().lower() for v in left.get(key, []) if isinstance(v, str) and v.strip()}
        rset = {v.strip().lower() for v in right.get(key, []) if isinstance(v, str) and v.strip()}
        common = sorted(lset & rset)
        if common:
            shared[key] = common
            total += len(common)
        else:
            shared[key] = []
    return shared, total


def _norm_upper_set(values: list[str] | None) -> frozenset[str]:
    if not values:
        return frozenset()
    return frozenset(v.strip().upper() for v in values if isinstance(v, str) and v.strip())


def _resolve_link_org(a: CorrelatableItem, b: CorrelatableItem) -> tuple[bool, UUID | None]:
    """Never cross-link two distinct orgs; return (allowed, link_organization_id)."""
    if a.organization_id is not None and b.organization_id is not None:
        if a.organization_id != b.organization_id:
            return False, None
        return True, a.organization_id
    return True, a.organization_id or b.organization_id


def _evaluate_pair(
    left: CorrelatableItem,
    right: CorrelatableItem,
    *,
    left_title_tokens: frozenset[str],
    right_title_tokens: frozenset[str],
    left_content_tokens: frozenset[str],
    right_content_tokens: frozenset[str],
) -> DetectedCorrelation | None:
    allowed, link_org_id = _resolve_link_org(left, right)
    if not allowed or left.id == right.id:
        return None

    # Canonical pair ordering: left_item_id < right_item_id
    if left.id > right.id:
        left, right = right, left
        left_title_tokens, right_title_tokens = right_title_tokens, left_title_tokens
        left_content_tokens, right_content_tokens = right_content_tokens, left_content_tokens

    fp_match = bool(
        left.normalized_fingerprint
        and right.normalized_fingerprint
        and left.normalized_fingerprint.lower() == right.normalized_fingerprint.lower()
    )
    hash_match = bool(
        left.content_hash
        and right.content_hash
        and left.content_hash.lower() == right.content_hash.lower()
    )
    title_jaccard = _jaccard(left_title_tokens, right_title_tokens)
    content_jaccard = _jaccard(left_content_tokens, right_content_tokens)

    shared_iocs, shared_ioc_count = _shared_iocs(left.extracted_iocs, right.extracted_iocs)
    shared_cves = sorted(_norm_upper_set(left.cve_ids) & _norm_upper_set(right.cve_ids))
    shared_mitre = sorted(
        _norm_upper_set(left.mitre_techniques) & _norm_upper_set(right.mitre_techniques)
    )

    relation_type: str | None = None
    similarity_score = 0.0

    if fp_match or hash_match:
        relation_type = "exact_duplicate"
        similarity_score = 1.0
    elif content_jaccard >= NEAR_DUPLICATE_THRESHOLD:
        relation_type = "near_duplicate"
        similarity_score = round(content_jaccard, 4)
    elif shared_ioc_count > 0:
        relation_type = "shared_ioc"
        similarity_score = round(min(0.95, 0.55 + 0.10 * shared_ioc_count), 4)
    elif shared_cves:
        relation_type = "shared_cve"
        similarity_score = round(min(0.90, 0.45 + 0.12 * len(shared_cves)), 4)
    elif len(shared_mitre) >= 2 or (
        len(shared_mitre) >= 1 and title_jaccard >= MITRE_TITLE_JACCARD_THRESHOLD
    ):
        relation_type = "shared_mitre"
        similarity_score = round(
            min(0.85, 0.30 + 0.10 * len(shared_mitre) + 0.20 * title_jaccard),
            4,
        )

    if relation_type is None:
        return None

    match_reasons: dict[str, object] = {
        "fingerprint_match": fp_match,
        "content_hash_match": hash_match,
        "title_jaccard": round(title_jaccard, 4),
        "content_jaccard": round(content_jaccard, 4),
        "shared_cves": shared_cves,
        "shared_iocs": shared_iocs,
        "shared_mitre": shared_mitre,
    }
    return DetectedCorrelation(
        organization_id=link_org_id,
        left_item_id=left.id,
        right_item_id=right.id,
        relation_type=relation_type,
        similarity_score=similarity_score,
        match_reasons=match_reasons,
        detector_version=DETECTOR_VERSION,
    )


def detect_correlations(items: list[CorrelatableItem]) -> list[DetectedCorrelation]:
    """Bucketed deterministic deduplication & correlation (avoids naive O(n^2) comparisons)."""
    if len(items) < 2:
        return []

    by_id: dict[UUID, CorrelatableItem] = {}
    title_tokens: dict[UUID, frozenset[str]] = {}
    content_tokens: dict[UUID, frozenset[str]] = {}

    by_fingerprint: dict[str, list[UUID]] = defaultdict(list)
    by_content_hash: dict[str, list[UUID]] = defaultdict(list)
    by_cve: dict[str, list[UUID]] = defaultdict(list)
    by_ioc: dict[str, list[UUID]] = defaultdict(list)
    by_mitre: dict[str, list[UUID]] = defaultdict(list)
    by_title_token: dict[str, list[UUID]] = defaultdict(list)

    for item in items:
        if item.id in by_id:
            continue
        by_id[item.id] = item
        t_text = item.normalized_title or item.title
        c_text = f"{t_text} {item.cleaned_text or item.summary or ''}".strip()
        tt = _tokenize(t_text)
        ct = _tokenize(c_text)
        title_tokens[item.id] = tt
        content_tokens[item.id] = ct

        if item.normalized_fingerprint:
            by_fingerprint[item.normalized_fingerprint.lower()].append(item.id)
        if item.content_hash:
            by_content_hash[item.content_hash.lower()].append(item.id)
        for cve in _norm_upper_set(item.cve_ids):
            by_cve[cve].append(item.id)
        for tech in _norm_upper_set(item.mitre_techniques):
            by_mitre[tech].append(item.id)
        raw_iocs = item.extracted_iocs or {}
        for key in _IOC_KEYS:
            seen_vals = {
                v.strip().lower() for v in raw_iocs.get(key, []) if isinstance(v, str) and v.strip()
            }
            for val in seen_vals:
                by_ioc[f"{key}:{val}"].append(item.id)
        for tok in tt:
            by_title_token[tok].append(item.id)

    total_items = len(by_id)
    max_token_bucket = max(4, int(total_items * 0.35)) if total_items >= 12 else total_items

    candidate_pairs: set[tuple[UUID, UUID]] = set()

    def _add_bucket(bucket: list[UUID]) -> None:
        if len(bucket) < 2:
            return
        unique_ids = sorted(set(bucket))
        for i, aid in enumerate(unique_ids):
            for bid in unique_ids[i + 1 :]:
                candidate_pairs.add((aid, bid))

    for bucket in by_fingerprint.values():
        _add_bucket(bucket)
    for bucket in by_content_hash.values():
        _add_bucket(bucket)
    for bucket in by_cve.values():
        _add_bucket(bucket)
    for bucket in by_ioc.values():
        _add_bucket(bucket)
    for bucket in by_mitre.values():
        _add_bucket(bucket)
    for bucket in by_title_token.values():
        if len(bucket) <= max_token_bucket:
            _add_bucket(bucket)

    results: list[DetectedCorrelation] = []
    for aid, bid in sorted(candidate_pairs):
        detected = _evaluate_pair(
            by_id[aid],
            by_id[bid],
            left_title_tokens=title_tokens[aid],
            right_title_tokens=title_tokens[bid],
            left_content_tokens=content_tokens[aid],
            right_content_tokens=content_tokens[bid],
        )
        if detected is not None:
            results.append(detected)

    results.sort(key=lambda r: (-r.similarity_score, r.relation_type, r.left_item_id))
    return results
