from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid5

from app.modules.iocs.validator import defang_value, validate_and_normalize_ioc

STIX_MAX_OBJECTS = 500
_THREATNEX_NS = uuid5(NAMESPACE_URL, "https://threatnex.local/stix21")

_TLP_MARKING_IDS: dict[str, str] = {
    "tlp_clear": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "tlp_green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "tlp_amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "tlp_amber_strict": "marking-definition--826578e1-40a3-4b3e-9c2d-9b3486600612",
    "tlp_red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

_TLP_MARKING_OBJECTS: dict[str, dict[str, Any]] = {
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:CLEAR",
        "definition": {"tlp": "clear"},
    },
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:GREEN",
        "definition": {"tlp": "green"},
    },
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:AMBER",
        "definition": {"tlp": "amber"},
    },
    "marking-definition--826578e1-40a3-4b3e-9c2d-9b3486600612": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--826578e1-40a3-4b3e-9c2d-9b3486600612",
        "created": "2022-10-01T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:AMBER+STRICT",
        "definition": {"tlp": "amber+strict"},
    },
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:RED",
        "definition": {"tlp": "red"},
    },
}

_PATTERN_RE_MAP: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ipv4", re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("ipv6", re.compile(r"ipv6-addr:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("domain", re.compile(r"domain-name:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("url", re.compile(r"url:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("sha256", re.compile(r"file:hashes\.'SHA-256'\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("md5", re.compile(r"file:hashes\.MD5\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("sha1", re.compile(r"file:hashes\.'SHA-1'\s*=\s*'([^']+)'", re.IGNORECASE)),
)


def stix_id(stix_type: str, key: str | UUID) -> str:
    return f"{stix_type}--{uuid5(_THREATNEX_NS, f'{stix_type}:{key}')}"


def _iso(dt: datetime | None) -> str:
    if dt is None:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _escape_stix(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def ioc_to_stix_pattern(ioc_type: str, normalized_value: str) -> str:
    esc = _escape_stix(normalized_value)
    if ioc_type == "ipv4":
        return f"[ipv4-addr:value = '{esc}']"
    if ioc_type == "ipv6":
        return f"[ipv6-addr:value = '{esc}']"
    if ioc_type == "domain":
        return f"[domain-name:value = '{esc}']"
    if ioc_type == "url":
        return f"[url:value = '{esc}']"
    if ioc_type == "sha256":
        return f"[file:hashes.'SHA-256' = '{esc}']"
    if ioc_type == "sha1":
        return f"[file:hashes.'SHA-1' = '{esc}']"
    if ioc_type == "md5":
        return f"[file:hashes.MD5 = '{esc}']"
    return f"[email-addr:value = '{esc}']"


def parse_stix_pattern(pattern: str) -> tuple[str, str] | None:
    """Extract (ioc_type, raw_value) from a simple STIX 2.1 comparison pattern."""
    for ioc_type, regex in _PATTERN_RE_MAP:
        match = regex.search(pattern)
        if match:
            raw = match.group(1).strip().replace("\\'", "'").replace("\\\\", "\\")
            if raw:
                return ioc_type, raw
    return None


def _marking_refs(classification: str | None) -> list[str]:
    raw = (
        (classification or "").strip().lower().replace(":", "_").replace("+", "_").replace("-", "_")
    )
    ref = _TLP_MARKING_IDS.get(raw)
    if not ref and raw in {"clear", "green", "amber", "amber_strict", "red"}:
        ref = _TLP_MARKING_IDS.get(f"tlp_{raw}")
    return [ref] if ref else []


def _ext_refs_from_row(row: Any) -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    source_ref = getattr(row, "source_reference_url", None) or getattr(row, "source_url", None)
    source_name = getattr(row, "source_name", None) or "threatnex"
    if isinstance(source_ref, str) and source_ref.strip():
        refs.append({"source_name": str(source_name)[:120], "url": source_ref.strip()})
    raw_refs = getattr(row, "source_refs", None)
    if isinstance(raw_refs, list):
        for item in raw_refs:
            if isinstance(item, str) and item.strip():
                refs.append({"source_name": str(source_name)[:120], "external_id": item.strip()})
            elif isinstance(item, dict) and item.get("source_name"):
                refs.append(item)
    return refs


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return (s or "imported")[:160]


def serialize_bundle(
    *,
    iocs: list[Any],
    actors: list[Any],
    malware: list[Any],
    campaigns: list[Any],
    vulnerabilities: list[Any],
    correlations: list[Any],
    reports: list[Any],
) -> dict[str, Any]:
    """Pure Python STIX 2.1 bundle serializer with TLP 2.0 marking definitions."""
    objects: list[dict[str, Any]] = []
    used_markings: set[str] = set()
    exported_entity_ids: list[str] = []

    def _attach_marking(obj: dict[str, Any], row: Any) -> None:
        raw_cls = getattr(row, "classification", None) or getattr(row, "tlp_level", None)
        refs = _marking_refs(raw_cls)
        if refs:
            obj["object_marking_refs"] = refs
            used_markings.update(refs)

    for row in iocs:
        ts = _iso(getattr(row, "created_at", None))
        obj: dict[str, Any] = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": stix_id("indicator", row.id),
            "created": ts,
            "modified": _iso(getattr(row, "updated_at", None) or getattr(row, "created_at", None)),
            "name": row.defanged_value[:160],
            "description": row.description or f"Exported from THREATNEX ({row.source_name})",
            "pattern": ioc_to_stix_pattern(row.ioc_type, row.normalized_value),
            "pattern_type": "stix",
            "valid_from": _iso(getattr(row, "first_seen_at", None) or row.created_at),
            "confidence": int(row.confidence or 50),
            "labels": list(row.tags or []),
            "x_threatnex_epistemic": row.epistemic_label,
            "x_threatnex_source": row.source_name,
        }
        ext_refs = _ext_refs_from_row(row)
        if ext_refs:
            obj["external_references"] = ext_refs
        _attach_marking(obj, row)
        exported_entity_ids.append(obj["id"])
        objects.append(obj)

    for row in actors:
        ts = _iso(getattr(row, "created_at", None))
        obj = {
            "type": "threat-actor",
            "spec_version": "2.1",
            "id": stix_id("threat-actor", row.id),
            "created": ts,
            "modified": _iso(getattr(row, "updated_at", None) or row.created_at),
            "name": row.name,
            "description": row.description or "",
            "aliases": list(row.aliases or []),
            "threat_actor_types": [row.actor_type] if row.actor_type else ["unknown"],
            "confidence": int(getattr(row, "attribution_confidence", 50) or 50),
            "x_threatnex_epistemic": getattr(row, "epistemic_label", "source_claim"),
        }
        ext_refs = _ext_refs_from_row(row)
        if ext_refs:
            obj["external_references"] = ext_refs
        _attach_marking(obj, row)
        exported_entity_ids.append(obj["id"])
        objects.append(obj)

    for row in malware:
        ts = _iso(getattr(row, "created_at", None))
        obj = {
            "type": "malware",
            "spec_version": "2.1",
            "id": stix_id("malware", row.id),
            "created": ts,
            "modified": _iso(getattr(row, "updated_at", None) or row.created_at),
            "name": row.name,
            "description": row.description or "",
            "aliases": list(row.aliases or []),
            "malware_types": [row.malware_type] if row.malware_type else ["unknown"],
            "is_family": True,
            "x_threatnex_epistemic": getattr(row, "epistemic_label", "source_claim"),
        }
        ext_refs = _ext_refs_from_row(row)
        if ext_refs:
            obj["external_references"] = ext_refs
        _attach_marking(obj, row)
        exported_entity_ids.append(obj["id"])
        objects.append(obj)

    for row in campaigns:
        ts = _iso(getattr(row, "created_at", None))
        obj = {
            "type": "campaign",
            "spec_version": "2.1",
            "id": stix_id("campaign", row.id),
            "created": ts,
            "modified": _iso(getattr(row, "updated_at", None) or row.created_at),
            "name": row.name,
            "description": row.description or "",
            "aliases": list(row.aliases or []),
            "objective": row.objective or "",
            "confidence": int(getattr(row, "confidence", 50) or 50),
            "x_threatnex_epistemic": getattr(row, "epistemic_label", "source_claim"),
        }
        ext_refs = _ext_refs_from_row(row)
        if ext_refs:
            obj["external_references"] = ext_refs
        _attach_marking(obj, row)
        exported_entity_ids.append(obj["id"])
        objects.append(obj)

    for row in vulnerabilities:
        ts = _iso(getattr(row, "created_at", None))
        obj = {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": stix_id("vulnerability", row.id),
            "created": ts,
            "modified": _iso(getattr(row, "updated_at", None) or row.created_at),
            "name": row.cve_id,
            "description": row.description or row.title,
            "external_references": [{"source_name": "cve", "external_id": row.cve_id}],
            "x_threatnex_epistemic": getattr(row, "epistemic_label", "source_claim"),
        }
        _attach_marking(obj, row)
        exported_entity_ids.append(obj["id"])
        objects.append(obj)

    stix_type_map = {
        "ioc": "indicator",
        "threat_actor": "threat-actor",
        "malware": "malware",
        "campaign": "campaign",
        "vulnerability": "vulnerability",
    }
    for row in correlations:
        lt = stix_type_map.get(row.left_entity_type)
        rt = stix_type_map.get(row.right_entity_type)
        if not lt or not rt or not row.left_entity_id or not row.right_entity_id:
            continue
        obj = {
            "type": "relationship",
            "spec_version": "2.1",
            "id": stix_id("relationship", row.id),
            "created": _iso(row.created_at),
            "modified": _iso(getattr(row, "updated_at", None) or row.created_at),
            "relationship_type": row.relation_type.replace("_", "-"),
            "source_ref": stix_id(lt, row.left_entity_id),
            "target_ref": stix_id(rt, row.right_entity_id),
            "confidence": int(round(float(row.correlation_score) * 100)),
            "x_threatnex_epistemic": row.epistemic_label,
        }
        _attach_marking(obj, row)
        objects.append(obj)

    for row in reports:
        ts = _iso(getattr(row, "created_at", None))
        obj = {
            "type": "report",
            "spec_version": "2.1",
            "id": stix_id("report", row.id),
            "created": ts,
            "modified": _iso(getattr(row, "updated_at", None) or row.created_at),
            "name": row.title,
            "description": str(
                getattr(row, "executive_summary", None)
                or getattr(row, "summary", None)
                or getattr(row, "description", None)
                or ""
            ),
            "published": _iso(getattr(row, "approved_at", None) or row.created_at),
            "report_types": ["threat-report"],
            "object_refs": list(exported_entity_ids),
            "confidence": int(getattr(row, "confidence", 50) or 50),
            "x_threatnex_epistemic": getattr(row, "epistemic_label", "analyst_assessment"),
        }
        caveat = getattr(row, "attribution_caveat", None)
        if caveat:
            obj["x_threatnex_attribution_caveat"] = str(caveat)
        gaps = getattr(row, "intelligence_gaps", None)
        if gaps:
            obj["x_threatnex_intelligence_gaps"] = gaps
        ext_refs = _ext_refs_from_row(row)
        if ext_refs:
            obj["external_references"] = ext_refs
        _attach_marking(obj, row)
        objects.append(obj)

    # Prepend deduplicated STIX 2.1 / TLP 2.0 marking-definition objects.
    marking_objs = [
        _TLP_MARKING_OBJECTS[mid] for mid in sorted(used_markings) if mid in _TLP_MARKING_OBJECTS
    ]
    all_objects = marking_objs + objects

    bundle_key = f"{len(all_objects)}:" + ",".join(o["id"] for o in all_objects[:10])
    return {
        "type": "bundle",
        "id": stix_id("bundle", bundle_key),
        "objects": all_objects,
    }


def validate_stix_bundle(bundle: Any) -> tuple[str | None, list[dict[str, Any]]]:
    """Validate STIX 2.1 bundle envelope and cap object count."""
    if not isinstance(bundle, dict):
        raise ValueError("STIX payload must be a JSON object.")
    if bundle.get("type") != "bundle":
        raise ValueError("STIX payload must have type='bundle'.")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError("STIX bundle must contain an 'objects' list.")
    if len(objects) > STIX_MAX_OBJECTS:
        raise ValueError(f"STIX bundle exceeds max limit of {STIX_MAX_OBJECTS} objects.")
    bundle_id = str(bundle.get("id"))[:128] if bundle.get("id") else None
    valid_objs = [o for o in objects if isinstance(o, dict)]
    return bundle_id, valid_objs


def normalize_stix_indicator(obj: dict[str, Any]) -> dict[str, str] | None:
    pattern = obj.get("pattern")
    if not isinstance(pattern, str):
        return None
    parsed = parse_stix_pattern(pattern)
    if parsed is None:
        return None
    ioc_type, raw_value = parsed
    try:
        norm = validate_and_normalize_ioc(ioc_type, raw_value)
        return {
            "ioc_type": norm.ioc_type,
            "raw_value": norm.raw_value,
            "normalized_value": norm.normalized_value,
            "defanged_value": defang_value(norm.ioc_type, norm.normalized_value),
        }
    except Exception:
        return None


def extract_cve_from_stix(obj: dict[str, Any]) -> str | None:
    name = str(obj.get("name") or "").strip().upper()
    if re.match(r"^CVE-\d{4}-\d{4,7}$", name):
        return name
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict):
            ext = str(ref.get("external_id") or "").strip().upper()
            if re.match(r"^CVE-\d{4}-\d{4,7}$", ext):
                return ext
    return None
