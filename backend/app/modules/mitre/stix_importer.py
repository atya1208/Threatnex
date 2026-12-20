from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import MitreTactic, MitreTechnique

MAX_STIX_BUNDLE_BYTES = 25 * 1024 * 1024  # 25 MiB guard
_MAX_FAILED_RECORDS = 50
_TACTIC_RE = re.compile(r"^TA\d{4}$")
_TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_VER_NUM_RE = re.compile(r"\d+")

SUPPORTED_STIX_TYPES: frozenset[str] = frozenset(
    {
        "x-mitre-tactic",
        "attack-pattern",
        "intrusion-set",
        "malware",
        "tool",
        "course-of-action",
        "relationship",
        "identity",
        "marking-definition",
        "x-mitre-matrix",
    }
)


@dataclass
class StixImportReport:
    attack_version: str
    dry_run: bool = False
    tactics_upserted: int = 0
    tactics_created: int = 0
    tactics_updated: int = 0
    techniques_upserted: int = 0
    techniques_created: int = 0
    techniques_updated: int = 0
    subtechniques_upserted: int = 0
    subtechniques_created: int = 0
    subtechniques_updated: int = 0
    skipped_objects: int = 0
    duplicate_objects: int = 0
    older_version_skipped: int = 0
    unchanged_objects: int = 0
    revoked_count: int = 0
    deprecated_count: int = 0
    relationships_valid: int = 0
    relationships_missing_target: int = 0
    duplicate_relationships: int = 0
    supported_object_counts: dict[str, int] = field(default_factory=dict)
    unsupported_object_counts: dict[str, int] = field(default_factory=dict)
    failed_objects: list[str] = field(default_factory=list)


def _extract_attack_ref(obj: dict[str, object]) -> tuple[str | None, str | None]:
    refs = obj.get("external_references")
    if not isinstance(refs, list):
        return None, None
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        if ref.get("source_name") == "mitre-attack":
            ext_id = str(ref.get("external_id") or "").strip().upper()
            url = str(ref.get("url") or "").strip() or None
            return ext_id or None, url
    return None, None


def _parse_version_tuple(raw: str | None) -> tuple[int, ...] | None:
    if not raw:
        return None
    nums = [int(n) for n in _VER_NUM_RE.findall(raw)]
    return tuple(nums) if nums else None


def _is_older_version(incoming: str, existing: str | None) -> bool:
    inc_t = _parse_version_tuple(incoming)
    ext_t = _parse_version_tuple(existing)
    if inc_t is None or ext_t is None:
        return False
    return inc_t < ext_t


def _build_detection_guidance(raw: dict[str, object]) -> str | None:
    parts: list[str] = []
    det = str(raw.get("x_mitre_detection") or "").strip()
    if det:
        parts.append(det)
    ds = raw.get("x_mitre_data_sources")
    if isinstance(ds, list):
        cleaned = [str(x).strip() for x in ds if isinstance(x, str) and x.strip()]
        if cleaned:
            parts.append(f"Data Sources: {', '.join(cleaned[:25])}")
    return "\n\n".join(parts)[:4000] if parts else None


def _record_failure(report: StixImportReport, message: str) -> None:
    report.skipped_objects += 1
    if len(report.failed_objects) < _MAX_FAILED_RECORDS:
        report.failed_objects.append(message[:200])


def import_stix_bundle_detailed(
    db: Session,
    *,
    bundle: dict[str, object],
    domain: str,
    attack_version: str,
    org_id: UUID | None = None,
    dry_run: bool = False,
) -> StixImportReport:
    """Bounded offline STIX 2.1 ATT&CK importer with version checks & full reporting."""
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid STIX 2.1 payload: expected type='bundle' with an 'objects' array.",
        )

    spec_version = bundle.get("spec_version")
    if spec_version is not None and str(spec_version).strip() != "2.1":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unsupported STIX spec_version '{spec_version}'. Expected '2.1'.",
        )

    encoded_size = len(json.dumps(bundle).encode("utf-8"))
    if encoded_size > MAX_STIX_BUNDLE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"STIX bundle exceeds {MAX_STIX_BUNDLE_BYTES} byte limit.",
        )

    objects: list[object] = bundle["objects"]  # type: ignore[assignment]
    report = StixImportReport(attack_version=attack_version, dry_run=dry_run)

    # Deduplicate by STIX id & tally supported/unsupported types transparently
    supported_counter: Counter[str] = Counter()
    unsupported_counter: Counter[str] = Counter()
    seen_stix_ids: set[str] = set()
    unique_objects: list[dict[str, object]] = []

    for raw in objects:
        if not isinstance(raw, dict):
            _record_failure(report, "Non-object entry inside STIX 'objects' array.")
            continue
        obj_type = str(raw.get("type") or "").strip()
        if not obj_type:
            _record_failure(report, "STIX object missing required 'type' field.")
            continue
        obj_id = str(raw.get("id") or "").strip()
        if obj_id:
            if obj_id in seen_stix_ids:
                report.duplicate_objects += 1
                continue
            seen_stix_ids.add(obj_id)
        if obj_type in SUPPORTED_STIX_TYPES:
            supported_counter[obj_type] += 1
            unique_objects.append(raw)
        else:
            unsupported_counter[obj_type] += 1

    report.supported_object_counts = dict(sorted(supported_counter.items()))
    report.unsupported_object_counts = dict(sorted(unsupported_counter.items()))

    existing_tactics = {
        t.tactic_id: t
        for t in db.execute(
            select(MitreTactic)
            .where(MitreTactic.domain == domain)
            .where(
                MitreTactic.organization_id.is_(None)
                if org_id is None
                else MitreTactic.organization_id == org_id
            )
        )
        .scalars()
        .all()
    }
    short_to_tactic_id: dict[str, str] = {
        t.short_name.lower(): t.tactic_id for t in existing_tactics.values()
    }

    # Pass 1: x-mitre-tactic objects
    order_cursor = max((t.display_order for t in existing_tactics.values()), default=0)
    for raw in unique_objects:
        if raw.get("type") != "x-mitre-tactic":
            continue
        ext_id, _ = _extract_attack_ref(raw)
        name = str(raw.get("name") or "").strip()
        short_name = str(raw.get("x_mitre_shortname") or "").strip().lower()
        if not ext_id or not _TACTIC_RE.match(ext_id) or not name or not short_name:
            _record_failure(report, f"Invalid x-mitre-tactic (id={ext_id or 'missing'}).")
            continue
        desc = str(raw.get("description") or "").strip() or None
        existing = existing_tactics.get(ext_id)
        if existing is None:
            order_cursor += 1
            if not dry_run:
                row = MitreTactic(
                    organization_id=org_id,
                    tactic_id=ext_id,
                    domain=domain,
                    name=name[:120],
                    short_name=short_name[:120],
                    description=desc,
                    display_order=order_cursor,
                    attack_version=attack_version[:32],
                )
                db.add(row)
                existing_tactics[ext_id] = row
            report.tactics_created += 1
            report.tactics_upserted += 1
        elif _is_older_version(attack_version, existing.attack_version):
            report.older_version_skipped += 1
        else:
            changed = (
                existing.name != name[:120]
                or existing.short_name != short_name[:120]
                or existing.description != desc
                or existing.attack_version != attack_version[:32]
            )
            if changed:
                if not dry_run:
                    existing.name = name[:120]
                    existing.short_name = short_name[:120]
                    existing.description = desc
                    existing.attack_version = attack_version[:32]
                report.tactics_updated += 1
                report.tactics_upserted += 1
            else:
                report.unchanged_objects += 1
        short_to_tactic_id[short_name] = ext_id

    existing_techs = {
        t.technique_id: t
        for t in db.execute(
            select(MitreTechnique)
            .where(MitreTechnique.domain == domain)
            .where(
                MitreTechnique.organization_id.is_(None)
                if org_id is None
                else MitreTechnique.organization_id == org_id
            )
        )
        .scalars()
        .all()
    }

    # Pass 2: attack-pattern objects (techniques & sub-techniques)
    for raw in unique_objects:
        if raw.get("type") != "attack-pattern":
            continue
        ext_id, url = _extract_attack_ref(raw)
        name = str(raw.get("name") or "").strip()
        if not ext_id or not _TECH_RE.match(ext_id) or not name:
            _record_failure(report, f"Invalid attack-pattern (id={ext_id or 'missing'}).")
            continue
        is_sub = bool(raw.get("x_mitre_is_subtechnique")) or ("." in ext_id)
        parent_id = ext_id.split(".", 1)[0] if is_sub else None
        if is_sub and (not parent_id or not re.match(r"^T\d{4}$", parent_id)):
            _record_failure(report, f"Invalid sub-technique parent for {ext_id}.")
            continue
        tactic_ids: list[str] = []
        for kcp in raw.get("kill_chain_phases") or []:
            if isinstance(kcp, dict) and kcp.get("kill_chain_name") in (
                "mitre-attack",
                "mitre-mobile-attack",
                "mitre-ics-attack",
            ):
                phase = str(kcp.get("phase_name") or "").strip().lower()
                tid = short_to_tactic_id.get(phase)
                if tid and tid not in tactic_ids:
                    tactic_ids.append(tid)
        platforms = [
            str(p).strip()
            for p in (raw.get("x_mitre_platforms") or [])
            if isinstance(p, str) and p.strip()
        ]
        desc = str(raw.get("description") or "").strip() or None
        guidance = _build_detection_guidance(raw)
        is_dep = bool(raw.get("x_mitre_deprecated"))
        is_rev = bool(raw.get("revoked"))
        if is_dep:
            report.deprecated_count += 1
        if is_rev:
            report.revoked_count += 1

        existing = existing_techs.get(ext_id)
        if existing is None:
            if not dry_run:
                row = MitreTechnique(
                    organization_id=org_id,
                    technique_id=ext_id,
                    parent_technique_id=parent_id,
                    is_subtechnique=is_sub,
                    domain=domain,
                    name=name[:200],
                    tactic_ids=tactic_ids,
                    platforms=platforms,
                    description=desc,
                    detection_guidance=guidance,
                    is_deprecated=is_dep,
                    is_revoked=is_rev,
                    attack_version=attack_version[:32],
                    catalog_source="stix_import",
                    reference_url=url,
                )
                db.add(row)
                existing_techs[ext_id] = row
            if is_sub:
                report.subtechniques_created += 1
                report.subtechniques_upserted += 1
            else:
                report.techniques_created += 1
                report.techniques_upserted += 1
        elif _is_older_version(attack_version, existing.attack_version):
            report.older_version_skipped += 1
        else:
            changed = (
                existing.name != name[:200]
                or existing.tactic_ids != tactic_ids
                or existing.platforms != platforms
                or existing.description != desc
                or (guidance is not None and existing.detection_guidance != guidance)
                or bool(existing.is_deprecated) != is_dep
                or bool(existing.is_revoked) != is_rev
                or existing.attack_version != attack_version[:32]
            )
            if changed:
                if not dry_run:
                    existing.name = name[:200]
                    existing.parent_technique_id = parent_id
                    existing.is_subtechnique = is_sub
                    existing.tactic_ids = tactic_ids
                    existing.platforms = platforms
                    existing.description = desc
                    if guidance is not None:
                        existing.detection_guidance = guidance
                    existing.is_deprecated = is_dep
                    existing.is_revoked = is_rev
                    existing.attack_version = attack_version[:32]
                    existing.catalog_source = "stix_import"
                    if url:
                        existing.reference_url = url
                if is_sub:
                    report.subtechniques_updated += 1
                    report.subtechniques_upserted += 1
                else:
                    report.techniques_updated += 1
                    report.techniques_upserted += 1
            else:
                report.unchanged_objects += 1

    # Pass 3: Validate relationship references & detect duplicates
    seen_rels: set[tuple[str, str, str]] = set()
    for raw in unique_objects:
        if raw.get("type") != "relationship":
            continue
        src_ref = str(raw.get("source_ref") or "").strip()
        tgt_ref = str(raw.get("target_ref") or "").strip()
        rel_type = str(raw.get("relationship_type") or "").strip()
        if not src_ref or not tgt_ref or not rel_type:
            _record_failure(report, "Relationship missing source_ref/target_ref/relationship_type.")
            continue
        key = (src_ref, rel_type, tgt_ref)
        if key in seen_rels:
            report.duplicate_relationships += 1
            continue
        seen_rels.add(key)
        if src_ref not in seen_stix_ids or tgt_ref not in seen_stix_ids:
            report.relationships_missing_target += 1
        else:
            report.relationships_valid += 1

    if not dry_run:
        db.flush()
    return report


def import_stix_bundle(
    db: Session,
    *,
    bundle: dict[str, object],
    domain: str,
    attack_version: str,
    org_id: UUID | None = None,
) -> tuple[int, int, int, int]:
    """Backward-compatible wrapper returning (tactics, techniques, subtechniques, skipped)."""
    rep = import_stix_bundle_detailed(
        db,
        bundle=bundle,
        domain=domain,
        attack_version=attack_version,
        org_id=org_id,
        dry_run=False,
    )
    return (
        rep.tactics_upserted,
        rep.techniques_upserted,
        rep.subtechniques_upserted,
        rep.skipped_objects,
    )
