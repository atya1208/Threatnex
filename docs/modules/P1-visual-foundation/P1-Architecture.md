# P1 — Visual Foundation, Brand Mark, Optional Snow & Command Palette: Architecture

- **Branch:** `feat/p1-visual-foundation-snow` (stacked on `feat/m27-vulnerability-intelligence` @ `8231d6e`)
- **Migration:** `20261219_0023_ui_motion_preferences.py` (`down_revision: 20261219_0022`, **no new table** — `TABLE_COUNT` stays `33`)
- **Dependencies:** Zero new Python or npm dependencies (crisp inline SVGs + native `<canvas>`).

## 1. Backend / Database (M10 Additive)
- `user_settings` extended with:
  - `background_effect` (`VARCHAR(16)`, `NOT NULL`, default `'none'`, check `ck_user_settings_bg_effect_valid`: `IN ('none', 'snow')`)
  - `reduced_motion_override` (`VARCHAR(16)`, `NOT NULL`, default `'system'`, check `ck_user_settings_motion_valid`: `IN ('system', 'reduce', 'allow')`)
- Existing `ENABLE` + `FORCE ROW LEVEL SECURITY` and `user_settings_tenant_isolation` policy (`FOR ALL`) preserved intact.
- Exposed on `GET /api/v1/settings/me` and `PATCH /api/v1/settings/me` (`extra="forbid"`, CSRF + auth, redacted `settings.updated` audit event).

## 2. Design System (`tokens.css` + `base.css`)
- `frontend/src/styles/tokens.css` (imported before `base.css` in `main.tsx`):
  - **Dark Mode (Ops Center Default):** canvas `#0B0F17`, surface `#111827`, elevated `#182235`, border `#24324A`, accent `#14B8A6`, text `#E2E8F0`, muted `#94A3B8` (`>= 4.5:1` contrast).
  - **Light Mode (Daylight Parity):** canvas `#F8FAFC`, surface `#FFFFFF`, elevated `#F1F5F9`, border `#CBD5E1`, accent `#0F766E`, text `#0F172A`, muted `#475569`.
  - **Typography:** Inter/system UI sans (`13.5px` body, `11px` uppercase tracked headers) + monospace `tabular-nums`.
  - **Badge Scales:** Severity (`critical`..`unknown`), FIRST TLP (`red`/`amber_strict`/`amber`/`green`/`clear`), Admiralty (`A–F`), and Epistemic pills visually separated from severity (`Observed Fact` solid blue, `Source Claim` slate outline, `Analyst Assessment` teal, `Hypothesis` dashed amber, `Not Established` muted grey).
- `base.css` retains every existing class name used across M01–M27 while adding `.info-box`, `.checkbox-inline`, sticky table headers, zebra hover rows, subtle scrollbars, responsive breakpoints, and `@media (prefers-reduced-motion: reduce)` CSS safeguards.

## 3. Shared Zero-Dependency UI Primitives (`frontend/src/components/ui/`)
- `Icons.tsx`: compact 16px stroke SVG icons + custom geometric `ThreatNexLogo` shield/nexus mark.
- `Badge.tsx`: `SeverityBadge`, `TlpBadge`, `EpistemicBadge`, `AdmiraltyBadge`, `StatusBadge`.
- `StateViews.tsx`: `EmptyState`, `ErrorBanner`, `LoadingSkeleton`.
- `SlideOverDrawer.tsx`: right-hand inspector drawer (ARIA dialog, `Escape`, backdrop click, focus restoration).
- `CommandPalette.tsx`: `Ctrl+K` / `Cmd+K` launcher with arrow keys, `Enter`, `Esc`, route jump across M01–M27, theme toggle, and Snow mute/enable.
- `SnowCanvas.tsx`: optional ambient `<canvas>` (`<= 32` low-opacity particles, `pointer-events: none`, fixed behind content, honors OS `prefers-reduced-motion: reduce` + user override, pauses when `document.hidden`, cancels `rAF` and listeners cleanly on unmount).

## 4. App Shell, Settings & Dashboard
- `App.tsx`: `ThreatNexLogo`, collapsible grouped sidebar (**Command**, **Collection**, **Analysis**, **System**), desktop rail collapse (React state only — no `localStorage`), top bar with breadcrumb / `Ctrl+K` trigger / quick Snow toggle / Dark-Light toggle / role badge, `React.lazy` + `Suspense` route-level splitting (`LoadingSkeleton` fallback). Only `threatnex-theme` remains in `localStorage` (zero tokens or motion/rail state stored locally).
- `SettingsView.tsx`: **Motion & Ambient Background** controls with honest OS `prefers-reduced-motion: reduce` suppression notice.
- `DashboardView.tsx`: 4 grouped CTI Ops KPI bands with quick route shortcuts, preserving every existing KPI label and value.
