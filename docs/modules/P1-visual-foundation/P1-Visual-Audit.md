# P1 — Visual Foundation Redesign: Pre-Implementation Visual Audit

- **Date (UTC):** `2026-12-19`
- **Branch:** `feat/p1-visual-foundation-snow` (from `feat/m27-vulnerability-intelligence` @ `8231d6e`)
- **Scope:** Additive visual upgrade across M05 App Shell, M06 Analyst Dashboard, M10 User Settings, and shared CSS/UI primitives without rebuilding existing routes or breaking M01–M27 workflows/tests.

## 1. Inspected Files & Baseline Findings

- `frontend/src/styles/base.css` (`882` lines) — single flat stylesheet mixing tokens, layout, components, and epistemic colors; no dedicated `tokens.css`, no `tabular-nums` helper, inconsistent cyan `#22d3ee` accent across flat cards, no sticky table header or zebra hover styling, no subtle scrollbars, no `@media (prefers-reduced-motion: reduce)` safeguard.
- `frontend/src/app/App.tsx` (`602` lines) — **24 flat, ungrouped sidebar navigation items** (hard to scan as modules grew from M01 to M27), no geometric brand mark, no collapsible desktop rail, no keyboard-first `Ctrl+K` command launcher, no quick ambient motion/snow mute button, and eager static imports of all 24 feature views in the initial graph.
- `frontend/src/features/dashboard/DashboardView.tsx` (`376` lines) — renders **38 KPI items inside a single undifferentiated `.meta-grid`**, making it hard for an analyst to scan Collection vs IOC Pipeline vs Threat Entities vs Workspace status at a glance; no quick jump shortcuts to module routes.
- `frontend/src/features/settings/SettingsView.tsx` (`254` lines) — persists `theme`, `density`, `timezone`, `auto_defang_iocs`, and `ai_assistant_enabled`, but has **no ambient background effect or reduced-motion override controls**, and no honest OS `prefers-reduced-motion` detection notice.
- **Representative Feature Views Audited:**
  - `SourcesView.tsx` (`699` lines), `FeedsView.tsx` (`432` lines), `CertInView.tsx` (`655` lines), `IocManagerView.tsx` (`902` lines), `ThreatActorsView.tsx` (`935` lines), `CampaignsView.tsx` (`1024` lines), `VulnerabilitiesView.tsx` (`1235` lines).
  - **Shared pattern defects:** All reuse `.status-card`, `.meta-grid`, `.filter-row`, `.tiny-pill`, `.epistemic-badge`, `.schema-table`, and `.revision-item`. Because `epistemic-badge` used generic ok/warn/err colors (`epistemic-fact` green, `epistemic-hypothesis` red, `epistemic-assessment` amber), epistemic certainty was visually confused with severity! Missing standardized Severity (`critical/high/medium/low/unknown`), FIRST TLP (`red/amber_strict/amber/green/clear`), and Admiralty (`A–F`) badge primitives. Notice `VulnerabilitiesView.tsx` also introduced `info-box` and `checkbox-inline` classes not yet styled in `base.css`.

## 2. How P1 Resolves Each Defect Safely

| Defect | P1 Resolution | Non-Breaking Guarantee |
| :--- | :--- | :--- |
| Unstructured tokens & harsh cyan | New `tokens.css` (imported before `base.css`) with restrained Ops Center Dark (`#0B0F17`/`#111827`/`#14B8A6`) & Daylight Light (`#F8FAFC`/`#FFFFFF`/`#0F766E`) tokens + `>= 4.5:1` contrast | Keeps every existing CSS variable alias and class name used by M01–M27 |
| Epistemic vs Severity color collision | Semantic badge tokens & `Badge.tsx` primitives: Observed Fact (solid blue), Source Claim (slate outline), Analyst Assessment (teal), Hypothesis (dashed amber), Unknown (muted grey); distinct Severity, FIRST TLP, and Admiralty scales | Updates `.epistemic-*` CSS classes directly so existing views upgrade immediately |
| Unstyled `info-box` / `checkbox-inline` & flat tables | Styled `.info-box`, `.checkbox-inline`, sticky `.schema-table th`, zebra hover rows, subtle scrollbars, `tabular-nums`, crisp focus rings, and `@media (prefers-reduced-motion: reduce)` | Zero markup changes required in M11–M27 views |
| Flat 24-item sidebar & missing brand mark | Grouped collapsible sidebar (**Command**, **Collection**, **Analysis**, **System**), desktop rail collapse (React state only — no `localStorage`), `ThreatNexLogo` inline SVG shield/nexus mark, mobile drawer preserved | All existing M01–M27 route IDs & labels remain clickable; zero dead links for P2/P3 |
| No keyboard launcher | `CommandPalette.tsx` (`Ctrl+K`/`Cmd+K`, arrows, Enter, `Esc`) jumping to any M01–M27 route, toggling Dark/Light, and toggling Snow On/Off | Zero external dependencies |
| No ambient motion safety or optional snow | M10 migration `20261219_0023` adds `background_effect` (`none`/`snow`) & `reduced_motion_override` (`system`/`reduce`/`allow`) to `user_settings`; `SnowCanvas.tsx` (`<=35` particles, `pointer-events: none`, pauses on `document.hidden`, honors OS `prefers-reduced-motion`) | Disabled by default (`none`); zero `rAF` loop when off or suppressed |
| Undifferentiated 38-KPI wall on Dashboard | Grouped CTI Ops KPI bands (**Collection & Freshness**, **IOC & Risk Pipeline**, **Threat Entities & CVEs**, **Workspace & Org**) with quick route shortcuts | Preserves every single KPI label & numeric `<dd>` asserted by existing tests |
| Missing shared drawer/state primitives & lazy routes | `Icons.tsx`, `Badge.tsx`, `StateViews.tsx`, `SlideOverDrawer.tsx`, plus `React.lazy` + `Suspense` route code splitting while keeping `manualChunks` (`< 500 kB`) | Compatible with all existing Vitest tests |
