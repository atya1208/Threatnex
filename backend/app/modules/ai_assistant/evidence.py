from __future__ import annotations

import re
from typing import Any

_CITE_REF_RE = re.compile(r"\[S(\d+)\]")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

AI_DRAFT_BANNER = "AI Draft — Needs Analyst Review"
NOT_ESTABLISHED_LABEL = "Not Established / Not Available"


def _flatten_defanged_iocs(extracted: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for bucket, vals in (extracted or {}).items():
        if isinstance(vals, list):
            for v in vals:
                if isinstance(v, str) and v.strip():
                    out.append(f"{bucket}: {v.strip()}")
    return out


def find_unsupported_claims(
    *,
    output_text: str | None,
    citations: list[dict[str, object]],
    known_cves: list[str],
) -> list[dict[str, str]]:
    """Flag citation IDs or CVEs in generated text that lack backing in supplied evidence."""
    if not output_text:
        return []
    flagged: list[dict[str, str]] = []
    max_cite = len(citations)
    seen_bad_cites: set[int] = set()
    for match in _CITE_REF_RE.finditer(output_text):
        idx = int(match.group(1))
        if (idx < 1 or idx > max_cite) and idx not in seen_bad_cites:
            seen_bad_cites.add(idx)
            flagged.append(
                {
                    "statement": f"Referenced citation [S{idx}]",
                    "reason": (
                        f"Source [S{idx}] does not exist in supplied evidence bundle "
                        f"({max_cite} source(s) attached)."
                    ),
                }
            )

    known_cve_set = {c.upper() for c in known_cves}
    seen_bad_cves: set[str] = set()
    for match in _CVE_RE.finditer(output_text):
        cve = match.group(0).upper()
        if cve not in known_cve_set and cve not in seen_bad_cves:
            seen_bad_cves.add(cve)
            flagged.append(
                {
                    "statement": f"Referenced {cve}",
                    "reason": f"{cve} is not present in the supplied context or grounded records.",
                }
            )
    return flagged


def build_evidence_grounded_output(
    *,
    output_text: str | None,
    citations: list[dict[str, object]],
    extracted_iocs_defanged: dict[str, Any] | None = None,
    cve_ids: list[str] | None = None,
    draft_attack_candidates: list[dict[str, Any]] | None = None,
    source_entity_type: str = "none",
    raw_input_text: str = "",
) -> dict[str, object]:
    """Build deterministic v1.2.3 EvidenceGroundedOutput separating facts/claims/assessments."""
    safe_cves = sorted({c.upper() for c in (cve_ids or []) if isinstance(c, str) and c.strip()})
    input_cves = {m.group(0).upper() for m in _CVE_RE.finditer(raw_input_text or "")}
    known_cves = sorted(set(safe_cves) | input_cves)
    flat_iocs = _flatten_defanged_iocs(extracted_iocs_defanged or {})
    attack_cands = list(draft_attack_candidates or [])

    verified_facts: list[dict[str, object]] = []
    source_reported_claims: list[dict[str, object]] = []
    assessments: list[dict[str, object]] = []
    hypotheses: list[dict[str, object]] = []
    alternative_explanations: list[str] = []
    intelligence_gaps: list[str] = []

    cite_refs = [f"S{idx + 1}" for idx in range(len(citations))]
    for idx, cite in enumerate(citations):
        ref = f"S{idx + 1}"
        label = str(cite.get("label") or cite.get("source_name") or "Record")
        src_name = str(cite.get("source_name") or "Supplied Record")
        observed_at = cite.get("observed_at")
        if source_entity_type in ("intel_item", "certin_advisory"):
            source_reported_claims.append(
                {
                    "statement": f"{src_name} reported: {label}",
                    "source_refs": [ref],
                    "caveat": "External source claim — requires independent corroboration.",
                    "observed_at": observed_at,
                }
            )
        else:
            verified_facts.append(
                {
                    "statement": f"Grounded DB record [{ref}] ({src_name}): {label}",
                    "source_refs": [ref],
                    "observed_at": observed_at,
                }
            )

    for ioc_line in flat_iocs[:15]:
        verified_facts.append(
            {
                "statement": f"Extracted indicator (defanged): {ioc_line}",
                "source_refs": cite_refs or ["INPUT"],
                "observed_at": None,
            }
        )

    for cve in safe_cves[:10]:
        verified_facts.append(
            {
                "statement": f"Referenced vulnerability identifier: {cve}",
                "source_refs": cite_refs or ["INPUT"],
                "observed_at": None,
            }
        )

    if verified_facts or source_reported_claims:
        basis = cite_refs or ["INPUT"]
        assessments.append(
            {
                "statement": (
                    f"Context contains {len(verified_facts)} fact(s) and "
                    f"{len(source_reported_claims)} source claim(s) eligible for analyst triage."
                ),
                "based_on": basis,
            }
        )
    else:
        intelligence_gaps.append(
            f"{NOT_ESTABLISHED_LABEL}: No grounded DB records or verifiable indicators supplied."
        )

    if attack_cands:
        tids = ", ".join(str(c.get("technique_id")) for c in attack_cands[:10])
        hypotheses.append(
            {
                "statement": f"Candidate ATT&CK technique mapping(s): {tids}",
                "validation_needed": (
                    "Confirm host/network telemetry before promoting to confirmed mapping."
                ),
            }
        )
    else:
        hypotheses.append(
            {
                "statement": f"Threat actor attribution and TTP intent: {NOT_ESTABLISHED_LABEL}",
                "validation_needed": (
                    "Attach corroborated telemetry, malware samples, or advisories."
                ),
            }
        )

    alternative_explanations.append(
        "Indicators may reflect benign infrastructure, shared hosting, or stale reporting."
    )
    if not citations:
        intelligence_gaps.append("No linked internal DB source record attached to this run.")
    if citations and all(not c.get("observed_at") for c in citations):
        intelligence_gaps.append("Observation timestamps are missing on attached source record(s).")
    if not flat_iocs:
        intelligence_gaps.append("No defanged network/file IOCs extracted from supplied context.")
    if len(citations) < 2:
        intelligence_gaps.append(
            "Single-source or uncorroborated context — victimology and timeline not established."
        )

    unsupported = find_unsupported_claims(
        output_text=output_text,
        citations=citations,
        known_cves=known_cves,
    )

    if len(citations) >= 2 and verified_facts and not unsupported:
        conf_level = "high"
        conf_rationale = f"{len(citations)} grounded source(s) with no unsupported claims detected."
    elif (citations or flat_iocs or safe_cves) and not unsupported:
        conf_level = "medium"
        conf_rationale = (
            "Partial evidence supplied (single source or input-only); corroboration recommended."
        )
    else:
        conf_level = "low"
        conf_rationale = (
            "Unsupported claim(s) flagged or insufficient grounded evidence supplied."
            if unsupported
            else "No grounded DB citations or verifiable indicators available."
        )

    return {
        "banner": AI_DRAFT_BANNER,
        "verified_facts": verified_facts,
        "source_reported_claims": source_reported_claims,
        "assessments": assessments,
        "hypotheses": hypotheses,
        "alternative_explanations": alternative_explanations,
        "confidence": {"level": conf_level, "rationale": conf_rationale},
        "unsupported_claims": unsupported,
        "intelligence_gaps": intelligence_gaps,
        "not_established": not bool(citations or flat_iocs or safe_cves),
    }
