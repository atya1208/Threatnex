# THREATNEX v2.0.1 — Design Handoff & Component Inventory

Branch: `main` (HEAD `ddce211`, plus additive uncommitted UI primitives/copy alignment)  
Database / Security Baseline: **77 PostgreSQL tables**, **74 `FORCE RLS` policies**, zero `localStorage` auth tokens, strict CSRF/TLP/defanging guards.

---

## 1. Design Token Contract (`tokens.json` / `tokens.css`)

- Source of truth: [tokens.json](../../frontend/src/styles/tokens.json) and `--tnx-*` `:root` variables in [tokens.css](../../frontend/src/styles/tokens.css).
- Drift check verified: **0** occurrences of `bg-slate-925` or raw `:entity[...]` artifacts across `frontend/src/`.
- Shared primitives: [LayoutPrimitives.tsx](../../frontend/src/components/ui/LayoutPrimitives.tsx) (`PageHeader`, `Card`, `KpiCard`, `SeverityBadge` for `Low | Moderate | High | Critical`), plus [SectionTabs.tsx](../../frontend/src/components/ui/SectionTabs.tsx), [FilterBar.tsx](../../frontend/src/components/ui/FilterBar.tsx), [DataTable.tsx](../../frontend/src/components/ui/DataTable.tsx), [EmptyState.tsx](../../frontend/src/components/ui/EmptyState.tsx) (re-exporting `StateViews.tsx`), [StatusBadge.tsx](../../frontend/src/components/ui/StatusBadge.tsx) (re-exporting `Badge.tsx`), [ConfidenceBadge.tsx](../../frontend/src/components/ui/ConfidenceBadge.tsx) (non-color-only symbol prefix), and [EntityPill.tsx](../../frontend/src/components/ui/EntityPill.tsx) (non-clickable auto-defanged IOC display).

---

## 2. View & Component Inventory

| Surface | Component | Key Regions / Props | RBAC Visibility | Test Spec |
| :--- | :--- | :--- | :--- | :--- |
| **Login** | `AuthPanel.tsx` | Brand copy (*"Cyber threat intelligence operations platform"*), *"Username or Email"*, *"Password"* + Show/Hide, *"Remember this device"*, *"Contact administrator"*; zero `localStorage` tokens | Public (unauthenticated) | `AuthPanel.test.tsx` |
| **Dashboard** | `DashboardView.tsx`, `IntelFilterBar.tsx`, `TodayBriefCard.tsx`, `SwitchableChartCard.tsx`, `DashboardSectionsGrid.tsx` | `Start | Dashboard` switcher, Quick Actions, Bento KPIs + 7-Day Trend, `All/Global/India/CERT-In/Watchlist Matches` filter bar, non-chat AI Brief (`TLP:AMBER`, defanged chips), `24h/7d/14d/30d` × `All/Global/India` × `Bar/Line/Donut` chart switcher, 8 Sections B–D cards | Authenticated (`viewer` read-only) | `DashboardView.test.tsx`, `DashboardIntelWidgets.test.tsx`, `LayoutPrimitives.test.tsx` |
| **Threat Actors** | `ThreatActorsView.tsx` | Dossier list + attribution caveat banner + defanged IOCs + `seed_type=threat_actor` hunt pivot | `INTEL_READ`; mutations require `CASES_MANAGE` + CSRF | `ThreatActorsView.test.tsx` |
| **Malware** | `MalwareView.tsx` | Family table + capabilities + defanged IOCs + `seed_type=malware` hunt pivot | `INTEL_READ`; mutations require `CASES_MANAGE` + CSRF | `MalwareView.test.tsx` |
| **Campaigns** | `CampaignsView.tsx` | Kill-chain timeline + defanged IOCs + `seed_type=campaign` hunt pivot | `INTEL_READ`; mutations require `CASES_MANAGE` + CSRF | `CampaignsView.test.tsx` |
| **Vulnerabilities** | `VulnerabilitiesView.tsx` | CVE/CVSS/KEV/EPSS table + honest `Not scored`/`Not provided` states + `seed_type=vulnerability` hunt pivot | `INTEL_READ`; sync requires `CASES_MANAGE` + CSRF | `VulnerabilitiesView.test.tsx` |
| **MITRE ATT&CK** | `MitreExplorerView.tsx` | Offline tactic/technique explorer + coverage heatmap | `INTEL_READ` | `MitreExplorerView.test.tsx` |
| **Hunting Room** | `HuntingRoomView.tsx`, `HuntGraphCanvas.tsx`, `HuntingV2Panel.tsx` | Fullscreen opaque portal (`zIndex: 99999`), unobstructed `← Exit Fullscreen`/`Reset View` (`zIndex: 100012`), Node Inspector (`zIndex: 100010/100011`) separating `Confidence` vs `Case Severity`, Relationships/Evidence list, quick promotions | `INTEL_READ`; pivots/writes require `CASES_MANAGE` + CSRF | `HuntingRoomView.test.tsx` |
| **Report Studio** | `ReportsView.tsx` | 21 backend templates (Phase 5 presets included), Draft → Review → Approve immutable versioning, DOCX/PDF/HTML export | `INTEL_READ`; writes/exports blocked (`403`) for `viewer` | `ReportsView.test.tsx` |
| **Report Workbench** | `WorkbenchView.tsx` (`#/workbench/*`) | Library (12 types), Templates (6 v1 starters), 3-panel Draft Workspace (reorderable blocks, editor, non-clickable defanged IOC panel), Exports | Auth-gated; `/autofill` requires `CASES_MANAGE` + CSRF | `WorkbenchView.test.tsx` |
| **STIX / TAXII** | `StixTaxiiView.tsx` | Bundle import/export (`TLP:RED` hard block, `TLP:AMBER` opt-in), TAXII connections (`secret_configured` boolean only) | `INTEL_READ`; export/writes require `CASES_MANAGE` + CSRF | `StixTaxiiView.test.tsx` |
| **Analytics & Notifications** | `AnalyticsView.tsx`, `NotificationsView.tsx` | 4 KPI cards, CSV/TXT exports, alert evaluation notice including outbound `webhooks_sent` counts | `INTEL_READ`; evaluate requires `CASES_MANAGE` + CSRF | `AnalyticsNotificationsView.test.tsx` |
| **Integrations** | `IntegrationsOverviewPanel.tsx` | 4 summary cards (`5`, `Enabled`, `86400s`, `Masked Only`), 5 sections (`Feed Providers`, `Enrichment Providers`, `Webhooks`, `STIX / TAXII`, `AI / Local Models`), slide-over config drawer | `viewer`/`analyst` read-only (`Inspect`); `admin` can `Configure` | `IntegrationsOverviewPanel.test.tsx` |
| **Users / Audit / Settings** | `UsersManagementView.tsx`, `AuditLogView.tsx`, `SettingsView.tsx` | Centered max-width containers, solid-opaque modals, redacted audit logs, theme/TZ/motion prefs | `admin` for user management; `AUDIT_READ` for audit log | `UsersManagementView.test.tsx`, `AuditLogView.test.tsx`, `SettingsView.test.tsx` |
| **About THREATNEX** | `AboutUsView.tsx` | Interactive 1–5 Threat Intelligence Lifecycle SVG, collapsed Supported Environments & Disclaimer popovers, 5-part *About THREATNEX* overview, News & Media Hub | Public / Authenticated | `AboutUsView.test.tsx`, `DashboardIntelWidgets.test.tsx` |

---

## 3. Intentional Differences & Test Compatibility Notes

- **App Shell Sidebar:** Preserves existing accordion `NAV_ITEMS` (instead of flattening into an ungrouped 8-item rail) so `AppShell.test.tsx` and `SchemaInspectorPanel.test.tsx` stay green. `#/workbench/*` routes are registered additively.
- **Dashboard Layout:** New `IntelFilterBar`, `TodayBriefCard`, `SwitchableChartCard`, and `DashboardSectionsGrid` are additive modules/widgets so existing `DashboardView.test.tsx` assertions (`Pipeline Trend`, Bento drawers) remain untouched.
- **Defanged IOCs:** Always rendered as plain text or `<code>` — never clickable `<a>` links (`closest("a") === null`).
- **Secrets & Tokens:** Zero raw API keys in responses (`****XXXX` masked only); zero auth tokens persisted in `localStorage`.
