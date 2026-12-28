# THREATNEX Workbench, Navigation & UI Cleanup Audit

Date: 2026-12-29  
Branch: `main` (zero DB/RLS changes — all 77 tables and 74 `FORCE RLS` policies preserved)

---

## 1. Template Reconciliation (Phase 0)

| Layer | Current Count | Notes |
| :--- | :--- | :--- |
| Existing `REPORT_TEMPLATES` (`reports/templates.py`) | **21** | 17 original + 4 Phase 5 presets (`daily_threat_brief`, `incident_support_report`, `india_advisory_digest`, `vulnerability_impact_report`) |
| New Additive Canonical Schema (`reports/workbench_schema.py`) | **12** report types / **19** reusable section blocks / **12** canonical specs | Covers all 6 v1 starter templates (`daily_threat_brief`, `incident_support_report`, `advisory_impact_report`, `threat_actor_profile`, `vulnerability_watch_report`, `india_advisory_digest`) without altering `REPORT_TEMPLATES` count (21) |

## 2. Shell, Header & Sidebar Audit

- **Header:** Logo, active section title, `About Us`, global search trigger, Snow/Theme toggles, and compact user profile dropdown (`Admin ▾` / `Analyst ▾` / `Viewer ▾`) are already solid opaque at `z-index: 100`.
- **Recommendation (deferred, non-breaking):** Consolidating the grouped accordion sidebar into a strict 8-item top-level rail (`Dashboard`, `Feeds`, `Hunts`, `IOCs`, `Reports`, `Analytics`, `Sources`, `Settings`) with sub-views inside tabs would require updating route tests in `AppShell.test.tsx` and `SchemaInspectorPanel.test.tsx`. Keep current accordion groups intact until a dedicated IA migration PR.

## 3. Dashboard & Page-Level Cleanup Notes

- **Dashboard (`DashboardView.tsx`):** Already provides the centered `Start | Dashboard` 2-tab switcher and restricts `<AppFooter />` to Dashboard & About Us. Keep the 4-KPI strip focused on **Active Alerts**, **Priority Advisories**, **Watchlist Hits**, and **Active Hunts**.
- **Feeds (`FeedsView.tsx`):** 3-column card grid + Table toggle, newest-first sorting, `seed_type=intel_item` trigger to Hunting Room, and quick-pivot links (`Threat Actors`, `Malware`, `CVEs`, `Report Studio`).
- **Hunts (`HuntingRoomView.tsx`):** Fullscreen opaque portal (`zIndex: 99999`) with solid unobstructed `← Exit Fullscreen` / `Reset View` toolbar (`zIndex: 100012`) and Node Inspector drawer (`zIndex: 100010/100011`) separating `Confidence` vs. `Case Severity`.
- **Workbench (`WorkbenchView.tsx`):** Additive 3-panel workspace (`Library`, `New Draft`, `Drafts`, `Templates`, `Exports`) built exclusively with `--tnx-*` dark-first design tokens from `tokens.json` / `tokens.css` and zero raw `:entity[...]` artifacts.
- **Analytics / Sources:** Keep existing exports and click-to-inspect source modals intact; surface `catalog-v2` tier/ingestion-mode counts via the new RBAC-gated endpoint.

## 4. Token Alignment

- `frontend/src/styles/tokens.json` provides clean, wrapper-free JSON with fixed `status.monitoring: "#F59E0B"`.
- `frontend/src/styles/tokens.css` exposes `--tnx-*` `:root` custom properties alongside legacy variables so existing light/dark views remain green.
