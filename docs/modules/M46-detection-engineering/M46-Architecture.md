# M46 — Detection Engineering Workbench: Architecture Brief

| Field | Value |
| :--- | :--- |
| **Module** | M46 — Detection Engineering Workbench (`YARA / Sigma / Snort / Suricata / KQL`) |
| **Branch** | `feat/m46-detection-rules-workbench` (stacked on `feat/ops-01-rls-backup-audit` @ `6f50087`) |
| **Migration** | `20261219_0033_detection_rules.py` (`TABLE_COUNT: 57 -> 58`) |
| **Dependencies** | Zero new Python or npm dependencies |

## 1. Database Schema (`20261219_0033`)
- **`detection_rules`** (strictly org-private `ENABLE` + `FORCE ROW LEVEL SECURITY`, `detection_rules_tenant_isolation`, `FOR ALL`):
  - `rule_code` (unique per org), `title`, `rule_format` (`yara|sigma|snort|kql_hunt|suricata`), `rule_content` (plain text, `<= 32000` chars), `severity`, `status` (`draft|reviewed|active|deprecated`), `epistemic_label` (`analyst_draft|tested_detection`), `tlp`, JSONB `mitre_technique_ids`, `linked_entity_type`/`linked_entity_id`, `author_notes`, `created_by_user_id`, `reviewed_by_user_id`.
  - Unique index: `uq_detection_rules_org_code`; lookup indexes: `ix_detection_rules_org_fmt_status`, `ix_detection_rules_org_linked`.

## 2. Backend Module (`backend/app/modules/detections/`, `/api/v1/detections`)
- **`validator.py`**: Pure offline static syntax sanity checker returning non-blocking `validation_warnings` (never executes rules) + MITRE ID normalizer.
- **`router.py`**: `GET ""`, `POST ""` (CSRF + `CASES_MANAGE`, `409` on duplicate `rule_code`, org-scoped entity link check), `GET /{id}` (`404` cross-org), `PATCH /{id}`, `DELETE /{id}` (admin-only `AUDIT_READ`), `GET /{id}/export` (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`).
- **Dashboard Hook**: `total_detection_rules` KPI.

## 3. Frontend (`frontend/src/features/detections/DetectionsView.tsx`)
- Lazy route `#/detections` under `Hunting` group (`p6-detections` chunk), indexed in Ctrl+K `CommandPalette`.
- Filterable table, monospace plain-text viewer w/ Copy & Download buttons (zero `innerHTML`), create/review/delete controls (`viewer`-hidden).
