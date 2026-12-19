from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from app.modules.threat_correlation.schemas import DERIVED_LIMITATION_NOTE

DETECTOR_VERSION = "m29.1"

DIRECT_RELATION_TYPES = frozenset({"direct_evidence", "analyst_linked"})


def make_entity_key(entity_type: str, identifier: str | UUID) -> str:
    val = str(identifier).strip()
    if entity_type == "mitre_technique":
        val = val.upper()
    else:
        val = val.lower()
    return f"{entity_type}:{val}"


def defang_value(raw: str) -> str:
    """Safely defang an indicator string if not already defanged."""
    text = raw.strip()
    if "[.]" in text or "hxxp" in text.lower():
        return text
    return (
        text.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
        .replace("@", "[at]")
    )


def canonicalize_pair(
    left: EntityNode,
    right: EntityNode,
) -> tuple[EntityNode, EntityNode]:
    if left.entity_key == right.entity_key:
        raise ValueError("Cannot correlate an entity with itself.")
    if left.entity_key < right.entity_key:
        return left, right
    return right, left


def resolve_pair_org_id(
    left: EntityNode,
    right: EntityNode,
    *,
    fallback_org_id: UUID | None = None,
) -> tuple[UUID | None, bool]:
    """Return (owner_org_id, allowed). Never link org_A with org_B or leak IOCs as shared."""
    lo = left.organization_id
    ro = right.organization_id
    if lo is not None and ro is not None and lo != ro:
        return None, False
    owner = lo or ro
    if left.entity_type == "ioc" or right.entity_type == "ioc":
        owner = owner or fallback_org_id
        if owner is None:
            return None, False
    return owner, True


@dataclass(frozen=True)
class EntityNode:
    entity_type: str
    entity_key: str
    entity_id: UUID | None
    label: str
    organization_id: UUID | None


@dataclass
class EntityFeatureSet:
    node: EntityNode
    ioc_keys: set[str] = field(default_factory=set)
    ioc_labels: dict[str, str] = field(default_factory=dict)
    cve_ids: set[str] = field(default_factory=set)
    mitre_ids: set[str] = field(default_factory=set)
    intel_keys: set[str] = field(default_factory=set)
    certin_keys: set[str] = field(default_factory=set)


@dataclass
class DirectEvidenceSpec:
    left: EntityNode
    right: EntityNode
    source_table: str
    record_id: str | None
    source_name: str
    reference_url: str | None
    observed_at: str | None
    epistemic_label: str
    summary: str
    score: float = 0.90


@dataclass
class CandidateCorrelation:
    organization_id: UUID | None
    left: EntityNode
    right: EntityNode
    relation_type: str
    correlation_score: float
    epistemic_label: str
    match_reasons: dict[str, Any]
    provenance_refs: list[dict[str, Any]]


def _empty_reasons(*, is_derived: bool) -> dict[str, Any]:
    return {
        "direct_sources": [],
        "shared_iocs_defanged": [],
        "shared_cves": [],
        "shared_mitre_ids": [],
        "shared_intel_ids": [],
        "shared_certin_ids": [],
        "overlap_count": 0,
        "limitations": DERIVED_LIMITATION_NOTE if is_derived else None,
    }


def _merge_candidate(
    store: dict[tuple[UUID | None, str, str], CandidateCorrelation],
    *,
    owner_org_id: UUID | None,
    left: EntityNode,
    right: EntityNode,
    relation_type: str,
    score: float,
    epistemic_label: str,
    reason_key: str,
    reason_values: list[str],
    provenance: dict[str, Any] | None = None,
) -> None:
    if left.entity_key == right.entity_key:
        return
    a, b = canonicalize_pair(left, right)
    store_key = (owner_org_id, a.entity_key, b.entity_key)
    is_derived = relation_type not in DIRECT_RELATION_TYPES
    existing = store.get(store_key)
    if existing is None:
        reasons = _empty_reasons(is_derived=is_derived)
        if reason_key in reasons and isinstance(reasons[reason_key], list):
            reasons[reason_key] = sorted(set(reason_values))
        prov_list = [provenance] if provenance else []
        cand = CandidateCorrelation(
            organization_id=owner_org_id,
            left=a,
            right=b,
            relation_type=relation_type,
            correlation_score=round(min(max(score, 0.0), 1.0), 2),
            epistemic_label=epistemic_label,
            match_reasons=reasons,
            provenance_refs=prov_list,
        )
        _recompute_overlap_count(cand)
        store[store_key] = cand
        return

    # Merge signals transparently
    cur_list = existing.match_reasons.get(reason_key)
    if isinstance(cur_list, list):
        existing.match_reasons[reason_key] = sorted(set(cur_list) | set(reason_values))
    if provenance and provenance not in existing.provenance_refs:
        if len(existing.provenance_refs) < 25:
            existing.provenance_refs.append(provenance)

    # Direct evidence always outranks derived overlaps
    if relation_type == "direct_evidence":
        existing.relation_type = "direct_evidence"
        existing.correlation_score = round(max(existing.correlation_score, min(score, 0.95)), 2)
        existing.match_reasons["limitations"] = None
        if existing.epistemic_label == "hypothesis" and epistemic_label != "hypothesis":
            existing.epistemic_label = epistemic_label
    elif existing.relation_type != "direct_evidence" and score > existing.correlation_score:
        existing.relation_type = relation_type
        existing.correlation_score = round(min(max(score, 0.0), 1.0), 2)
    _recompute_overlap_count(existing)


def _recompute_overlap_count(cand: CandidateCorrelation) -> None:
    mr = cand.match_reasons
    cand.match_reasons["overlap_count"] = (
        len(mr.get("direct_sources") or [])
        + len(mr.get("shared_iocs_defanged") or [])
        + len(mr.get("shared_cves") or [])
        + len(mr.get("shared_mitre_ids") or [])
        + len(mr.get("shared_intel_ids") or [])
        + len(mr.get("shared_certin_ids") or [])
    )


def compute_correlations(
    *,
    direct_specs: list[DirectEvidenceSpec],
    features: list[EntityFeatureSet],
    max_pairs_per_bucket: int = 250,
    max_bucket_size: int = 60,
) -> list[CandidateCorrelation]:
    """Deterministic offline cross-entity correlation using bucketed inverted indexes."""
    store: dict[tuple[UUID | None, str, str], CandidateCorrelation] = {}

    # Tier 1: Direct explicit provenance evidence (0.85-0.95)
    for spec in direct_specs:
        if spec.left.entity_key == spec.right.entity_key:
            continue
        owner_org, allowed = resolve_pair_org_id(spec.left, spec.right)
        if not allowed:
            continue
        prov = {
            "source_table": spec.source_table,
            "record_id": spec.record_id,
            "source_name": spec.source_name,
            "reference_url": spec.reference_url,
            "observed_at": spec.observed_at,
            "epistemic_label": spec.epistemic_label,
        }
        _merge_candidate(
            store,
            owner_org_id=owner_org,
            left=spec.left,
            right=spec.right,
            relation_type="direct_evidence",
            score=min(max(spec.score, 0.85), 0.95),
            epistemic_label=spec.epistemic_label or "source_claim",
            reason_key="direct_sources",
            reason_values=[f"{spec.source_table}: {spec.source_name}"],
            provenance=prov,
        )

    # Tier 2: Derived overlaps via inverted buckets (strictly hypothesis)
    ioc_buckets: dict[str, list[EntityFeatureSet]] = defaultdict(list)
    cve_buckets: dict[str, list[EntityFeatureSet]] = defaultdict(list)
    intel_buckets: dict[str, list[EntityFeatureSet]] = defaultdict(list)
    certin_buckets: dict[str, list[EntityFeatureSet]] = defaultdict(list)
    mitre_buckets: dict[str, list[EntityFeatureSet]] = defaultdict(list)

    for fs in features:
        for ik in fs.ioc_keys:
            ioc_buckets[ik].append(fs)
        for cve in fs.cve_ids:
            cve_buckets[cve].append(fs)
        for intel_k in fs.intel_keys:
            intel_buckets[intel_k].append(fs)
        for certin_k in fs.certin_keys:
            certin_buckets[certin_k].append(fs)
        if fs.node.entity_type in ("threat_actor", "malware", "campaign", "intel_item"):
            for mid in fs.mitre_ids:
                mitre_buckets[mid].append(fs)

    def _emit_bucket(
        buckets: dict[str, list[EntityFeatureSet]],
        *,
        relation_type: str,
        score: float,
        reason_key: str,
        label_fn: Any = None,
    ) -> None:
        for token in sorted(buckets):
            group = buckets[token]
            if len(group) < 2 or len(group) > max_bucket_size:
                continue
            emitted = 0
            for i in range(len(group)):
                for j in range(i + 1, len(group)):
                    if emitted >= max_pairs_per_bucket:
                        break
                    a_fs, b_fs = group[i], group[j]
                    if a_fs.node.entity_key == b_fs.node.entity_key:
                        continue
                    owner_org, allowed = resolve_pair_org_id(a_fs.node, b_fs.node)
                    if not allowed:
                        continue
                    val = label_fn(token, a_fs, b_fs) if label_fn else token
                    _merge_candidate(
                        store,
                        owner_org_id=owner_org,
                        left=a_fs.node,
                        right=b_fs.node,
                        relation_type=relation_type,
                        score=score,
                        epistemic_label="hypothesis",
                        reason_key=reason_key,
                        reason_values=[val],
                    )
                    emitted += 1

    _emit_bucket(
        ioc_buckets,
        relation_type="shared_ioc",
        score=0.75,
        reason_key="shared_iocs_defanged",
        label_fn=lambda tok, a, b: (
            a.ioc_labels.get(tok) or b.ioc_labels.get(tok) or defang_value(tok)
        ),
    )
    _emit_bucket(
        cve_buckets,
        relation_type="shared_cve",
        score=0.65,
        reason_key="shared_cves",
    )
    _emit_bucket(
        intel_buckets,
        relation_type="shared_intel_item",
        score=0.55,
        reason_key="shared_intel_ids",
    )
    _emit_bucket(
        certin_buckets,
        relation_type="shared_certin_advisory",
        score=0.55,
        reason_key="shared_certin_ids",
    )

    # MITRE ATT&CK overlap requires >= 2 shared techniques (0.40 - 0.65)
    mitre_pair_hits: dict[
        tuple[UUID | None, str, str], tuple[EntityNode, EntityNode, set[str]]
    ] = {}
    for mid in sorted(mitre_buckets):
        group = mitre_buckets[mid]
        if len(group) < 2 or len(group) > max_bucket_size:
            continue
        emitted = 0
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                if emitted >= max_pairs_per_bucket:
                    break
                a_node, b_node = group[i].node, group[j].node
                if a_node.entity_key == b_node.entity_key:
                    continue
                owner_org, allowed = resolve_pair_org_id(a_node, b_node)
                if not allowed:
                    continue
                ca, cb = canonicalize_pair(a_node, b_node)
                pk = (owner_org, ca.entity_key, cb.entity_key)
                if pk not in mitre_pair_hits:
                    mitre_pair_hits[pk] = (ca, cb, set())
                mitre_pair_hits[pk][2].add(mid)
                emitted += 1

    for (owner_org, _lk, _rk), (ca, cb, shared_ids) in mitre_pair_hits.items():
        if len(shared_ids) < 2:
            continue
        scaled_score = round(min(0.65, 0.40 + 0.05 * (len(shared_ids) - 2)), 2)
        _merge_candidate(
            store,
            owner_org_id=owner_org,
            left=ca,
            right=cb,
            relation_type="shared_mitre_overlap",
            score=scaled_score,
            epistemic_label="hypothesis",
            reason_key="shared_mitre_ids",
            reason_values=sorted(shared_ids),
        )

    return sorted(
        store.values(),
        key=lambda c: (-c.correlation_score, c.left.entity_key, c.right.entity_key),
    )


def build_neighborhood_graph(
    *,
    root_entity_key: str,
    rows: list[Any],
    depth: int = 1,
    max_nodes: int = 50,
    min_score: float = 0.0,
    include_dismissed: bool = False,
) -> dict[str, Any]:
    """Bounded BFS traversal returning deduplicated nodes, edges, and truncated flag."""
    capped_depth = 1 if depth < 1 else (2 if depth > 2 else depth)
    capped_max = max(1, min(max_nodes, 50))

    adj: dict[str, list[Any]] = defaultdict(list)
    meta_by_key: dict[str, tuple[str, str | None, str]] = {}
    for row in rows:
        if not include_dismissed and row.review_status == "dismissed":
            continue
        if float(row.correlation_score) < min_score:
            continue
        lk = row.left_entity_key
        rk = row.right_entity_key
        adj[lk].append(row)
        adj[rk].append(row)
        meta_by_key.setdefault(
            lk,
            (
                row.left_entity_type,
                str(row.left_entity_id) if row.left_entity_id else None,
                row.left_label_snapshot,
            ),
        )
        meta_by_key.setdefault(
            rk,
            (
                row.right_entity_type,
                str(row.right_entity_id) if row.right_entity_id else None,
                row.right_label_snapshot,
            ),
        )

    root_type = root_entity_key.split(":", 1)[0] if ":" in root_entity_key else "entity"
    root_meta = meta_by_key.get(root_entity_key, (root_type, None, root_entity_key))
    visited_depth: dict[str, int] = {root_entity_key: 0}
    nodes_out: dict[str, dict[str, Any]] = {
        root_entity_key: {
            "entity_key": root_entity_key,
            "entity_type": root_meta[0],
            "entity_id": root_meta[1],
            "label": root_meta[2],
            "depth": 0,
            "is_root": True,
        }
    }
    truncated = False
    queue: deque[tuple[str, int]] = deque([(root_entity_key, 0)])
    edges_seen: dict[str, dict[str, Any]] = {}

    while queue:
        cur_key, cur_d = queue.popleft()
        if cur_d >= capped_depth:
            continue
        neighbors = sorted(
            adj.get(cur_key, []),
            key=lambda r: (-float(r.correlation_score), str(r.id)),
        )
        for row in neighbors:
            other_key = (
                row.right_entity_key if row.left_entity_key == cur_key else row.left_entity_key
            )
            if other_key not in visited_depth:
                if len(nodes_out) >= capped_max:
                    truncated = True
                    continue
                visited_depth[other_key] = cur_d + 1
                om = meta_by_key[other_key]
                nodes_out[other_key] = {
                    "entity_key": other_key,
                    "entity_type": om[0],
                    "entity_id": om[1],
                    "label": om[2],
                    "depth": cur_d + 1,
                    "is_root": False,
                }
                queue.append((other_key, cur_d + 1))

            if other_key in nodes_out:
                eid = str(row.id)
                if eid not in edges_seen:
                    is_hyp = (
                        row.relation_type not in DIRECT_RELATION_TYPES
                        and row.review_status != "confirmed"
                    )
                    edges_seen[eid] = {
                        "id": eid,
                        "source_key": row.left_entity_key,
                        "target_key": row.right_entity_key,
                        "relation_type": row.relation_type,
                        "correlation_score": round(float(row.correlation_score), 2),
                        "review_status": row.review_status,
                        "epistemic_label": row.epistemic_label,
                        "is_hypothesis": is_hyp,
                        "is_shared": row.organization_id is None,
                    }

    return {
        "root_entity_key": root_entity_key,
        "depth": capped_depth,
        "max_nodes": capped_max,
        "min_score": min_score,
        "truncated": truncated,
        "nodes": list(nodes_out.values()),
        "edges": list(edges_seen.values()),
    }
