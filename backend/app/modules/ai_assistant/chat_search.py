from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    AIProviderConfig,
    Campaign,
    CertInAdvisory,
    EntityCorrelation,
    HuntCase,
    IntelligenceItem,
    IOCEnrichmentRecord,
    IOCReputationResult,
    IOCRiskAssessment,
    MalwareFamily,
    MitreTechnique,
    ThreatActor,
    ThreatReport,
    User,
    Vulnerability,
)
from app.modules.ai_assistant.assessment import ATTRIBUTION_CAVEAT, build_cti_assessment
from app.modules.ai_assistant.evidence import build_evidence_grounded_output
from app.modules.ai_assistant.providers import (
    ADAPTER_REGISTRY,
    AIProviderError,
    OfflineDeterministicAdapter,
)
from app.modules.iocs.validator import defang_value, validate_and_normalize_ioc
from app.modules.users.granular_rbac import can_access_record

ChatMode = Literal["intel_search", "ai_research", "ioc_investigation", "general_knowledge"]

_RED_TLP = {"tlp_red", "tlp:red", "red"}
_AMBER_TLP = {
    "tlp_amber",
    "tlp:amber",
    "amber",
    "tlp_amber_strict",
    "tlp:amber+strict",
    "amber_strict",
}

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_ATTACK_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_URL_RE = re.compile(r"\b(?:https?|hxxps?)://[^\s<>'\"]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\[\.\]|\.))+(?:[a-z]{2,12})\b", re.I
)


def extract_observables(text: str) -> list[dict[str, str]]:
    """Deterministically extract and defang IOCs, CVEs, and ATT&CK IDs from query text."""
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(obs_type: str, raw: str, norm: str | None = None, defanged: str | None = None) -> None:
        nval = norm or raw.strip()
        key = (obs_type, nval.lower())
        if key in seen:
            return
        seen.add(key)
        found.append(
            {
                "type": obs_type,
                "raw_value": raw.strip(),
                "normalized_value": nval,
                "defanged_value": defanged or nval,
            }
        )

    for m in _CVE_RE.finditer(text):
        _add("cve", m.group(0), m.group(0).upper(), m.group(0).upper())
    for m in _ATTACK_RE.finditer(text):
        _add("mitre_technique", m.group(0), m.group(0).upper(), m.group(0).upper())
    for m in _URL_RE.finditer(text):
        raw = (
            m.group(0)
            .replace("hxxps://", "https://")
            .replace("hxxp://", "http://")
            .replace("[.]", ".")
        )
        try:
            res = validate_and_normalize_ioc("url", raw)
            _add("url", m.group(0), res.normalized_value, defang_value("url", res.normalized_value))
        except Exception:
            _add("url", m.group(0), raw, defang_value("url", raw))
    for m in _IPV4_RE.finditer(text):
        try:
            res = validate_and_normalize_ioc("ipv4", m.group(0))
            _add(
                "ipv4", m.group(0), res.normalized_value, defang_value("ipv4", res.normalized_value)
            )
        except Exception:
            continue
    for m in _SHA256_RE.finditer(text):
        _add("sha256", m.group(0), m.group(0).lower(), m.group(0).lower())
    for m in _MD5_RE.finditer(text):
        _add("md5", m.group(0), m.group(0).lower(), m.group(0).lower())
    for m in _DOMAIN_RE.finditer(text):
        raw = m.group(0).replace("[.]", ".")
        try:
            res = validate_and_normalize_ioc("domain", raw)
            _add(
                "domain",
                m.group(0),
                res.normalized_value,
                defang_value("domain", res.normalized_value),
            )
        except Exception:
            continue
    return found


def _row_tlp(row: Any) -> str:
    raw = getattr(row, "classification", None) or getattr(row, "tlp_level", None) or ""
    return str(raw).strip().lower()


def _passes_gates(
    db: Session,
    user: User,
    row: Any,
    *,
    entity_type: str,
    include_amber: bool,
) -> tuple[bool, str | None]:
    tlp = _row_tlp(row)
    if tlp in _RED_TLP:
        return False, "tlp"
    if tlp in _AMBER_TLP and not include_amber:
        return False, "tlp"
    row_org = getattr(row, "organization_id", None)
    if row_org is not None and user.organization_id is not None:
        owner = (
            getattr(row, "owner_user_id", None)
            or getattr(row, "author_user_id", None)
            or getattr(row, "created_by_user_id", None)
        )
        vis = str(getattr(row, "visibility", None) or "org_wide")
        if not can_access_record(
            db,
            user,
            organization_id=user.organization_id,
            entity_type=entity_type,
            entity_id=row.id,
            owner_user_id=owner,
            visibility=vis,
            require_edit=False,
        ):
            return False, "visibility"
    return True, None


def _matches_query(text_fields: list[str | None], tokens: list[str]) -> bool:
    if not tokens:
        return False
    hay = " ".join(str(f or "") for f in text_fields).lower()
    return any(tok in hay for tok in tokens)


def federated_retrieve(
    db: Session,
    *,
    user: User,
    query: str,
    include_amber: bool = False,
    limit_per_source: int = 8,
) -> dict[str, Any]:
    """Query existing M12-M37 tables with strict TLP + Section 17 visibility gating."""
    assert user.organization_id is not None
    org_id = user.organization_id
    now_iso = datetime.now(UTC).isoformat()
    q_clean = query.strip()
    tokens = [t.lower() for t in re.split(r"[\s,;]+", q_clean) if len(t) >= 2]
    observables = extract_observables(q_clean)
    obs_values = {o["normalized_value"].lower() for o in observables}

    citations: list[dict[str, Any]] = []
    observed_data: list[dict[str, Any]] = []
    inferred_relationships: list[dict[str, Any]] = []
    unavailable_sources: list[str] = []
    excluded_tlp = 0
    excluded_vis = 0
    matched_ioc_ids: list[UUID] = []

    def _safe_query(source_name: str, fn: Any) -> list[Any]:
        try:
            return list(fn())
        except Exception:
            unavailable_sources.append(source_name)
            return []

    def _gate(rows: list[Any], entity_type: str) -> list[Any]:
        nonlocal excluded_tlp, excluded_vis
        kept: list[Any] = []
        for r in rows:
            ok, reason = _passes_gates(
                db, user, r, entity_type=entity_type, include_amber=include_amber
            )
            if ok:
                kept.append(r)
            elif reason == "tlp":
                excluded_tlp += 1
            elif reason == "visibility":
                excluded_vis += 1
        return kept

    # 1. IOCs (exact + token match)
    raw_iocs = _safe_query(
        "iocs",
        lambda: (
            db.execute(select(IOC).where(IOC.organization_id == org_id).limit(50)).scalars().all()
        ),
    )
    for r in _gate(raw_iocs, "ioc"):
        norm = str(getattr(r, "normalized_value", "")).lower()
        defanged = str(getattr(r, "defanged_value", norm))
        if norm in obs_values or _matches_query(
            [norm, defanged, getattr(r, "description", "")], tokens
        ):
            matched_ioc_ids.append(r.id)
            item = {
                "entity_type": "ioc",
                "id": str(r.id),
                "label": defanged,
                "source_name": getattr(r, "source_name", "IOC Manager"),
                "classification": _row_tlp(r) or "unclassified",
                "published_at": None,
                "observed_at": getattr(r, "first_seen_at", None).isoformat()
                if getattr(r, "first_seen_at", None)
                else None,
                "retrieved_at": now_iso,
            }
            citations.append(item)
            observed_data.append(item)
            if len(matched_ioc_ids) >= limit_per_source:
                break

    # 2. Enrichments, reputation, risk & correlations for matched IOCs
    if matched_ioc_ids:
        for enr in _safe_query(
            "ioc_enrichment_records",
            lambda: (
                db.execute(
                    select(IOCEnrichmentRecord).where(
                        IOCEnrichmentRecord.organization_id == org_id,
                        IOCEnrichmentRecord.ioc_id.in_(matched_ioc_ids),
                    )
                )
                .scalars()
                .all()
            ),
        ):
            observed_data.append(
                {
                    "entity_type": "ioc_enrichment",
                    "id": str(enr.id),
                    "provider": getattr(enr, "provider", "unknown"),
                    "status": getattr(enr, "status", "unknown"),
                    "retrieved_at": now_iso,
                }
            )
        for rep in _safe_query(
            "ioc_reputation_results",
            lambda: (
                db.execute(
                    select(IOCReputationResult).where(
                        IOCReputationResult.organization_id == org_id,
                        IOCReputationResult.ioc_id.in_(matched_ioc_ids),
                    )
                )
                .scalars()
                .all()
            ),
        ):
            observed_data.append(
                {
                    "entity_type": "ioc_reputation",
                    "id": str(rep.id),
                    "verdict": getattr(rep, "verdict", "unknown"),
                    "provider": getattr(rep, "provider", "unknown"),
                    "retrieved_at": now_iso,
                }
            )
        for risk in _safe_query(
            "ioc_risk_assessments",
            lambda: (
                db.execute(
                    select(IOCRiskAssessment).where(
                        IOCRiskAssessment.organization_id == org_id,
                        IOCRiskAssessment.ioc_id.in_(matched_ioc_ids),
                    )
                )
                .scalars()
                .all()
            ),
        ):
            inferred_relationships.append(
                {
                    "entity_type": "ioc_risk_assessment",
                    "id": str(risk.id),
                    "risk_level": getattr(risk, "risk_level", "unknown"),
                    "note": "Deterministic scoring assessment (inferred).",
                }
            )

    # 3. Feeds, CERT-In, Entities, MITRE, Reports, Hunts
    sources_spec: list[tuple[str, Any, str, list[str]]] = [
        ("intelligence_items", IntelligenceItem, "intel_item", ["title", "summary"]),
        (
            "certin_advisories",
            CertInAdvisory,
            "certin_advisory",
            ["advisory_id", "title", "summary"],
        ),
        ("threat_actors", ThreatActor, "threat_actor", ["name", "description"]),
        ("malware_families", MalwareFamily, "malware", ["name", "description"]),
        ("campaigns", Campaign, "campaign", ["name", "description", "objective"]),
        ("vulnerabilities", Vulnerability, "vulnerability", ["cve_id", "title", "description"]),
        (
            "mitre_techniques",
            MitreTechnique,
            "mitre_technique",
            ["external_id", "name", "description"],
        ),
        ("threat_reports", ThreatReport, "threat_report", ["report_number", "title"]),
        ("hunt_cases", HuntCase, "hunt_case", ["case_code", "title"]),
    ]

    for tbl_name, model, etype, fields in sources_spec:
        if hasattr(model, "organization_id"):
            if tbl_name in ("threat_reports", "hunt_cases"):
                stmt = select(model).where(model.organization_id == org_id).limit(25)
            else:
                stmt = (
                    select(model)
                    .where(or_(model.organization_id.is_(None), model.organization_id == org_id))
                    .limit(25)
                )
        else:
            stmt = select(model).limit(25)
        rows = _safe_query(tbl_name, lambda s=stmt: db.execute(s).scalars().all())
        count = 0
        for r in _gate(rows, etype):
            vals = [str(getattr(r, f, "") or "") for f in fields]
            if _matches_query(vals, tokens) or any(
                v.lower() in " ".join(vals).lower() for v in obs_values
            ):
                label = next((v for v in vals if v.strip()), tbl_name)
                pub = getattr(r, "published_at", None) or getattr(r, "approved_at", None)
                obs = getattr(r, "observed_at", None) or getattr(r, "created_at", None)
                rec = {
                    "entity_type": etype,
                    "id": str(r.id),
                    "label": label[:180],
                    "source_name": getattr(r, "source_name", None)
                    or getattr(r, "source_name_snapshot", None)
                    or tbl_name,
                    "classification": _row_tlp(r) or "unclassified",
                    "published_at": pub.isoformat() if hasattr(pub, "isoformat") else None,
                    "observed_at": obs.isoformat() if hasattr(obs, "isoformat") else None,
                    "retrieved_at": now_iso,
                }
                citations.append(rec)
                observed_data.append(rec)
                count += 1
                if count >= limit_per_source:
                    break

    # 4. Entity correlations (strictly placed into inferred_relationships)
    corrs = _safe_query(
        "entity_correlations",
        lambda: (
            db.execute(
                select(EntityCorrelation)
                .where(
                    or_(
                        EntityCorrelation.organization_id.is_(None),
                        EntityCorrelation.organization_id == org_id,
                    )
                )
                .limit(40)
            )
            .scalars()
            .all()
        ),
    )
    matched_id_strs = {str(x) for x in matched_ioc_ids} | {c["id"] for c in citations}
    for corr in corrs:
        lid = str(getattr(corr, "left_entity_id", "") or "")
        rid = str(getattr(corr, "right_entity_id", "") or "")
        if lid in matched_id_strs or rid in matched_id_strs:
            inferred_relationships.append(
                {
                    "entity_type": "entity_correlation",
                    "id": str(corr.id),
                    "relation_type": getattr(corr, "relation_type", "related_to"),
                    "left_entity_id": lid,
                    "right_entity_id": rid,
                    "confidence": float(getattr(corr, "correlation_score", 0.5) or 0.5),
                    "note": "Correlation link (inferred — verify primary evidence).",
                }
            )

    return {
        "citations": citations,
        "observed_data": observed_data,
        "inferred_relationships": inferred_relationships,
        "extracted_iocs": observables,
        "excluded_tlp_count": excluded_tlp,
        "excluded_visibility_count": excluded_vis,
        "unavailable_sources": sorted(set(unavailable_sources)),
    }


def _try_local_llm(
    db: Session,
    *,
    org_id: UUID,
    prompt: str,
    citations: list[dict[str, Any]],
    task_type: str,
    transport: httpx.BaseTransport | None = None,
) -> tuple[str, str, bool]:
    """Attempt local Ollama/llama.cpp synthesis; fall back cleanly to deterministic non-LLM."""
    cfg = db.execute(
        select(AIProviderConfig).where(
            AIProviderConfig.organization_id == org_id,
            AIProviderConfig.provider_key.in_(
                ("ollama_local", "llamacpp_local", "openai_compatible_local")
            ),
            AIProviderConfig.is_enabled.is_(True),
        )
    ).scalar_one_or_none()
    if cfg is not None:
        try:
            adapter = ADAPTER_REGISTRY[cfg.provider_key]
            res = adapter.run_task(
                task_type=task_type,
                text=prompt,
                citations=citations,
                mitre_catalog_labels={},
                base_url=cfg.base_url,
                model=cfg.default_model,
                timeout_seconds=min(int(cfg.timeout_seconds or 30), 60),
                max_output_tokens=min(int(cfg.max_output_tokens or 512), 1024),
                auth_mode="none",
                secret_env_var_name=None,
                input_truncated=False,
                transport=transport,
            )
            return res.output_text, cfg.provider_key, False
        except (AIProviderError, Exception):
            pass

    offline = OfflineDeterministicAdapter().run_task(
        task_type=task_type,
        text=prompt,
        citations=citations,
        mitre_catalog_labels={},
        base_url=None,
        model=None,
        timeout_seconds=5,
        max_output_tokens=512,
        auth_mode="none",
        secret_env_var_name=None,
        input_truncated=False,
    )
    return offline.output_text, "offline_deterministic", True


def execute_chat_query(
    db: Session,
    *,
    user: User,
    query: str,
    mode: ChatMode,
    include_amber: bool = False,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Execute one of the 4 conversational CTI modes with full privacy & honesty rules."""
    if mode == "general_knowledge":
        text_out, provider, is_fallback = _try_local_llm(
            db,
            org_id=user.organization_id,  # type: ignore[arg-type]
            prompt=query,
            citations=[],
            task_type="executive_summary",
            transport=transport,
        )
        return {
            "mode": mode,
            "content": (f"[Model Knowledge Only — Not Retrieved Current Intel]\n\n{text_out}"),
            "citations": [],
            "observed_vs_inferred": {"observed_data": [], "inferred_relationships": []},
            "extracted_iocs": extract_observables(query),
            "provider_used": provider,
            "is_offline_fallback": is_fallback,
            "model_knowledge_only": True,
            "excluded_tlp_count": 0,
            "excluded_visibility_count": 0,
            "unavailable_sources": [],
            "india_relevance": None,
            "intelligence_gaps": [],
            "pivot_suggestions": [],
        }

    retrieved = federated_retrieve(
        db,
        user=user,
        query=query,
        include_amber=include_amber,
    )
    citations = retrieved["citations"]
    obs_data = retrieved["observed_data"]
    inf_rels = retrieved["inferred_relationships"]
    observables = retrieved["extracted_iocs"]

    if mode == "intel_search":
        lines = [
            f"Found {len(citations)} matching record(s) via Neon FTS & exact lookup "
            "(no LLM invoked)."
        ]
        for idx, c in enumerate(citations[:10], start=1):
            lines.append(f"- [S{idx}] ({c['entity_type']}) {c['label']} — {c['source_name']}")
        if not citations:
            lines.append("No authorized matching records found in current corpus.")
        if retrieved["unavailable_sources"]:
            lines.append(
                f"Unavailable sources (not searched): {', '.join(retrieved['unavailable_sources'])}"
            )
        return {
            "mode": mode,
            "content": "\n".join(lines),
            "citations": citations,
            "observed_vs_inferred": {
                "observed_data": obs_data,
                "inferred_relationships": inf_rels,
            },
            "extracted_iocs": observables,
            "provider_used": "neon_fts_only",
            "is_offline_fallback": False,
            "model_knowledge_only": False,
            "excluded_tlp_count": retrieved["excluded_tlp_count"],
            "excluded_visibility_count": retrieved["excluded_visibility_count"],
            "unavailable_sources": retrieved["unavailable_sources"],
            "india_relevance": None,
            "intelligence_gaps": [],
            "pivot_suggestions": [],
        }

    if mode == "ioc_investigation":
        pivots = [
            f"Search related campaigns/actors for {o['defanged_value']}" for o in observables[:5]
        ] or ["Provide an IP, domain, URL, hash, CVE, or ATT&CK ID to generate targeted pivots."]
        content = (
            f"IOC Investigation complete: {len(obs_data)} observed record(s) and "
            f"{len(inf_rels)} inferred correlation/risk link(s). "
            f"{ATTRIBUTION_CAVEAT}"
        )
        return {
            "mode": mode,
            "content": content,
            "citations": citations,
            "observed_vs_inferred": {
                "observed_data": obs_data,
                "inferred_relationships": inf_rels,
            },
            "extracted_iocs": observables,
            "provider_used": "neon_fts_correlation",
            "is_offline_fallback": False,
            "model_knowledge_only": False,
            "excluded_tlp_count": retrieved["excluded_tlp_count"],
            "excluded_visibility_count": retrieved["excluded_visibility_count"],
            "unavailable_sources": retrieved["unavailable_sources"],
            "india_relevance": None,
            "intelligence_gaps": []
            if obs_data
            else ["No observed enrichment records found for supplied indicators."],
            "pivot_suggestions": pivots,
        }

    # mode == "ai_research"
    synth_text, provider, is_fallback = _try_local_llm(
        db,
        org_id=user.organization_id,  # type: ignore[arg-type]
        prompt=query,
        citations=citations,
        task_type="summarize",
        transport=transport,
    )
    ev = build_evidence_grounded_output(
        output_text=synth_text,
        citations=citations,
        extracted_iocs_defanged={
            "urls": [o["defanged_value"] for o in observables if o["type"] == "url"],
            "domains": [o["defanged_value"] for o in observables if o["type"] == "domain"],
            "ipv4": [o["defanged_value"] for o in observables if o["type"] == "ipv4"],
        },
        cve_ids=[o["normalized_value"] for o in observables if o["type"] == "cve"],
        raw_input_text=query,
    )
    assessment = build_cti_assessment(
        text=query + "\n" + " ".join(c["label"] for c in citations),
        evidence_grounded=ev,
        citations=citations,
    )
    header = "Offline Fallback (Non-LLM) — " if is_fallback else ""
    return {
        "mode": mode,
        "content": f"{header}{synth_text}",
        "citations": citations,
        "observed_vs_inferred": {
            "observed_data": obs_data,
            "inferred_relationships": inf_rels,
        },
        "extracted_iocs": observables,
        "provider_used": provider,
        "is_offline_fallback": is_fallback,
        "model_knowledge_only": False,
        "excluded_tlp_count": retrieved["excluded_tlp_count"],
        "excluded_visibility_count": retrieved["excluded_visibility_count"],
        "unavailable_sources": retrieved["unavailable_sources"],
        "india_relevance": assessment.get("india_relevance"),
        "intelligence_gaps": ev.get("intelligence_gaps") or [],
        "pivot_suggestions": [],
    }
