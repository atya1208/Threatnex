from __future__ import annotations

import json
import re
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import MitreTactic, MitreTechnique

MAX_STIX_BUNDLE_BYTES = 25 * 1024 * 1024  # 25 MiB guard
_TACTIC_RE = re.compile(r"^TA\d{4}$")
_TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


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


def import_stix_bundle(
    db: Session,
    *,
    bundle: dict[str, object],
    domain: str,
    attack_version: str,
    org_id: UUID | None = None,
) -> tuple[int, int, int, int]:
    """Bounded offline STIX 2.1 bundle parser & idempotent DB upsert."""
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid STIX 2.1 payload: expected type='bundle' with an 'objects' array.",
        )
    encoded_size = len(json.dumps(bundle).encode("utf-8"))
    if encoded_size > MAX_STIX_BUNDLE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"STIX bundle exceeds {MAX_STIX_BUNDLE_BYTES} byte limit.",
        )

    objects: list[object] = bundle["objects"]  # type: ignore[assignment]
    tactics_upserted = 0
    techniques_upserted = 0
    subtechniques_upserted = 0
    skipped = 0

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
    for raw in objects:
        if not isinstance(raw, dict) or raw.get("type") != "x-mitre-tactic":
            continue
        ext_id, _ = _extract_attack_ref(raw)
        name = str(raw.get("name") or "").strip()
        short_name = str(raw.get("x_mitre_shortname") or "").strip().lower()
        if not ext_id or not _TACTIC_RE.match(ext_id) or not name or not short_name:
            skipped += 1
            continue
        desc = str(raw.get("description") or "").strip() or None
        existing = existing_tactics.get(ext_id)
        if existing is None:
            order_cursor += 1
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
        else:
            existing.name = name[:120]
            existing.short_name = short_name[:120]
            existing.description = desc
            existing.attack_version = attack_version[:32]
        short_to_tactic_id[short_name] = ext_id
        tactics_upserted += 1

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

    # Pass 2: attack-pattern objects
    for raw in objects:
        if not isinstance(raw, dict) or raw.get("type") != "attack-pattern":
            continue
        ext_id, url = _extract_attack_ref(raw)
        name = str(raw.get("name") or "").strip()
        if not ext_id or not _TECH_RE.match(ext_id) or not name:
            skipped += 1
            continue
        is_sub = bool(raw.get("x_mitre_is_subtechnique")) or ("." in ext_id)
        parent_id = ext_id.split(".", 1)[0] if is_sub else None
        if is_sub and (not parent_id or not re.match(r"^T\d{4}$", parent_id)):
            skipped += 1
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
        is_dep = bool(raw.get("x_mitre_deprecated"))
        is_rev = bool(raw.get("revoked"))

        existing = existing_techs.get(ext_id)
        if existing is None:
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
                is_deprecated=is_dep,
                is_revoked=is_rev,
                attack_version=attack_version[:32],
                catalog_source="stix_import",
                reference_url=url,
            )
            db.add(row)
            existing_techs[ext_id] = row
        else:
            existing.name = name[:200]
            existing.parent_technique_id = parent_id
            existing.is_subtechnique = is_sub
            existing.tactic_ids = tactic_ids
            existing.platforms = platforms
            existing.description = desc
            existing.is_deprecated = is_dep
            existing.is_revoked = is_rev
            existing.attack_version = attack_version[:32]
            existing.catalog_source = "stix_import"
            if url:
                existing.reference_url = url
        if is_sub:
            subtechniques_upserted += 1
        else:
            techniques_upserted += 1

    db.flush()
    return tactics_upserted, techniques_upserted, subtechniques_upserted, skipped
