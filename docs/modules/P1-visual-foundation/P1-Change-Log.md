# P1 — Visual Foundation: Change Log

## `2026-12-19` — P1 Closeout (`feat/p1-visual-foundation-snow`)

### Added
- `backend/alembic/versions/20261219_0023_ui_motion_preferences.py` — adds `background_effect` (`'none'`/`'snow'`) & `reduced_motion_override` (`'system'`/`'reduce'`/`'allow'`) with `ck_user_settings_bg_effect_valid` and `ck_user_settings_motion_valid`.
- `frontend/src/styles/tokens.css` — CTI Ops Center Dark (`#0B0F17`/`#111827`/`#14B8A6`) & Daylight Light (`#F8FAFC`/`#FFFFFF`/`#0F766E`) tokens, typography, Severity, FIRST TLP, Admiralty, and distinct Epistemic scales.
- `frontend/src/components/ui/` — `Icons.tsx` (inline SVGs + `ThreatNexLogo`), `Badge.tsx`, `StateViews.tsx`, `SlideOverDrawer.tsx`, `CommandPalette.tsx` (`Ctrl+K`/`Cmd+K`), and `SnowCanvas.tsx` (low-resource `<canvas>` w/ OS reduced-motion + hidden-tab pause).
- `frontend/tests/SnowCanvas.test.tsx` & `frontend/tests/CommandPalette.test.tsx`.
- `docs/modules/P1-visual-foundation/` (`P1-Visual-Audit.md`, `P1-Architecture.md`, `P1-Testing-Report.md`, `P1-Change-Log.md`, `P1-Learning-Notes-Hinglish.md`).

### Changed
- `backend/app/db/models.py` & `backend/app/modules/settings/{schemas,router}.py` — added `background_effect` and `reduced_motion_override` (defaults, validation, audit logging).
- `backend/tests/test_database.py`, `backend/tests/test_system_schema.py`, `backend/tests/test_dashboard_and_settings.py` — updated head to `20261219_0023` (`23` revisions) and added motion enum validation tests.
- `frontend/src/main.tsx` & `frontend/src/styles/base.css` — imported `tokens.css`, styled `.info-box`/`.checkbox-inline`, sticky zebra tables, subtle scrollbars, drawer/palette/snow layers, responsive rail, and `@media (prefers-reduced-motion: reduce)`.
- `frontend/src/app/App.tsx` — `ThreatNexLogo`, collapsible grouped sidebar (`Command`/`Collection`/`Analysis`/`System`), desktop rail collapse (React state only), top bar (`Ctrl+K`, Snow toggle, theme toggle), `SnowCanvas`, `CommandPalette`, `React.lazy` + `Suspense` route code splitting.
- `frontend/src/features/settings/SettingsView.tsx` & `frontend/tests/SettingsView.test.tsx` — added Motion & Ambient Background controls with OS reduced-motion suppression notice.
- `frontend/src/features/dashboard/DashboardView.tsx` — grouped KPIs into 4 CTI Ops bands with quick route shortcuts (all existing KPI labels preserved).
- `docs/ROADMAP-STATUS.md` — marked P1 (`20261219_0023`) complete and queued P2 (`M36–M37 -> 20261219_0024`).
