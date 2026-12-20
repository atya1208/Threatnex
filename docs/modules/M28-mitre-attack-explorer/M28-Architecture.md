# M28 — MITRE ATT&CK Explorer: Architecture Brief

| Field | Value |
| :--- | :--- |
| **Module** | M28 — MITRE ATT&CK Explorer (`P6.1`) |
| **Branch** | `feat/m28-mitre-attack-explorer` (stacked on `feat/p5-provider-adapter-framework` @ `c550463`) |
| **Migration** | `20261219_0028_mitre_attack_explorer.py` (`TABLE_COUNT: 46 -> 49`) |
| **Catalog Baseline** | Enterprise ATT&CK `v20.1` (`15` tactics, `22` curated starter techniques/sub-techniques) |
| **Dependencies** | Zero new Python or npm dependencies; zero live internet calls |

## 1. Database Schema & Hybrid Multi-Tenancy (`20261219_0028`)

All three new tables use `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` with four explicit hybrid policies (`_read`, `_insert`, `_update`, `_delete`):

1. **`mitre_tactics`** (`admin_only_write=True`)
   - Stores tactic catalog rows (`tactic_id` `^TA[0-9]{4}$`, `domain` in `enterprise|mobile|ics`, `name`, `short_name`, `description`, `display_order >= 1`, `attack_version`).
   - Nullable `organization_id` supports shared read-only catalog (`NULL`) and future org-private custom extensions.
   - Partial unique indexes: `uq_mitre_tactics_shared` (`domain, tactic_id WHERE organization_id IS NULL`) and `uq_mitre_tactics_org` (`organization_id, domain, tactic_id WHERE organization_id IS NOT NULL`).
   - Lookup index: `ix_mitre_tactics_domain_order`.

2. **`mitre_techniques`** (`admin_only_write=True`)
   - Stores techniques and sub-techniques (`technique_id` `^T[0-9]{4}(\.[0-9]{3})?$`, `parent_technique_id`, `is_subtechnique`, `domain`, `name`, JSONB `tactic_ids`/`platforms`, `description`, `detection_guidance`, `is_deprecated`, `is_revoked`, `attack_version`, `catalog_source`, `reference_url`).
   - `subtechnique_parent_consistency` ensures top-level techniques have `parent_technique_id IS NULL` and sub-techniques always carry a valid parent ID.
   - Partial unique indexes: `uq_mitre_tech_shared` and `uq_mitre_tech_org`.
   - Lookup indexes: `ix_mitre_tech_dom_sub_id`, `ix_mitre_tech_parent_id`.

3. **`mitre_mappings`** (`admin_only_write=False`)
   - Evidence-backed technique links across 8 entity types: `threat_actor`, `malware`, `campaign`, `vulnerability`, `ioc`, `intel_item`, `certin_advisory`, and `hunt_case`.
   - Every target FK uses `ON DELETE SET NULL`. `target_fk_consistency` enforces that no unrelated entity FK column is set while remaining `ON DELETE SET NULL`-safe if the referenced target is deleted.
   - Requires non-blank `source_name` and `evidence_summary`, `confidence` in `0..100`, and explicit `epistemic_label` (`observed_fact`, `source_claim`, `analyst_assessment`, `hypothesis`, `not_established`).
   - Indexed on `technique_id`, `tactic_id`, `entity_type`, `(organization_id, created_at)`, and all 8 target FK columns.

## 2. Backend Module (`backend/app/modules/mitre/`)

- **`catalog_seed.py`**: Exact `15` Enterprise ATT&CK `v20.1` tactics (`TA0043`–`TA0040`, including `TA0005` Stealth and `TA0112` Defense Impairment) plus `22` `curated_starter` techniques/sub-techniques (including 5 v20 AI entries: `T1699`, `T1698`, `T1700`, `T1685.007`, `T1608.007`). Surfaces honest `STARTER_SCOPE_NOTE` directing analysts to import the official STIX 2.1 Enterprise JSON bundle locally for full coverage.
- **`stix_importer.py`**: Bounded offline STIX 2.1 `bundle` importer (`25 MiB` cap, rejects non-bundle payloads with `422`, upserts `x-mitre-tactic` and `attack-pattern` with `catalog_source="stix_import"`).
- **`service.py`**:
  - Idempotent `seed_starter_catalog()`.
  - `collect_entity_array_counts()` aggregating existing `mitre_techniques` arrays across M24 (`threat_actors`), M25 (`malware_families`), M26 (`campaigns`), and M16 (`intelligence_items`).
  - `create_mitre_mapping()` enforcing M09 static SSRF validation (`resolve_dns=False`) on `source_reference_url`, strict no-leak scoping (forcing `organization_id=actor_org_id` whenever linking org-private entities, `ioc`, or `hunt_case`, even if `is_shared=True`), and recording redacted audit event `mitre.mapping_added`.
- **`router.py`** (mounted at `/api/v1/mitre`):
  - `POST /catalog/seed` (admin-only, CSRF)
  - `POST /catalog/import` (admin-only, CSRF, offline STIX JSON)
  - `GET /matrix` (filters: `search`, `platform`, `include_subtechniques`, `mapped_only`)
  - `GET /techniques/{technique_id}` (detail, cross-referenced entity arrays, evidence-backed mappings with non-clickable defanged IOCs)
  - `POST /mappings` (CSRF, RBAC `analyst`/`admin`)
  - `DELETE /mappings/{mapping_id}` (CSRF, RBAC `analyst` org-only / `admin` shared or org)
- **Dashboard Hook**: `GET /api/v1/dashboard/summary` returns `mapped_mitre_techniques` count (aggregated distinct technique IDs).

## 3. Frontend UI (`frontend/src/features/mitre/MitreExplorerView.tsx`)

- Lazy-loaded route `#/mitre` under the `Analysis` group in `App.tsx` (automatically indexed in `CommandPalette`), emitted as dedicated Vite chunk `p6-mitre`.
- Honest catalog scope banner distinguishing `curated_starter` from full STIX 2.1 coverage.
- Admin-only `Seed v20.1 Starter` and local STIX JSON file import (`File.text()`).
- Horizontal 15-column Enterprise Matrix heatmap tinted strictly by real mapping/entity counts.
- Technique Inspector panel displaying safe external MITRE reference link (`rel="noopener noreferrer"`), cross-referenced entity counts, evidence-backed mappings with non-clickable defanged IOCs, and role-gated create/delete controls (hidden for `viewer`).
- Zero `innerHTML`/`dangerouslySetInnerHTML`; zero tokens or catalog blobs in `localStorage`.

## 4. Security Boundaries

- Static SSRF guard (`resolve_dns=False`) on `source_reference_url`; zero outbound network requests during seeding, import, or tests.
- Strict no-leak scoping prevents an org-private `ioc`, `hunt_case`, or org-scoped entity from ever being attached to a shared (`organization_id IS NULL`) mapping.
- Hybrid RLS (`ENABLE` + `FORCE ROW LEVEL SECURITY`) with admin-only catalog writes. Note: live multi-org RLS filtering remains subject to provisioning a `NOBYPASSRLS` runtime DB role (see Testing Report).
