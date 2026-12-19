# P1 — Visual Foundation, Brand Mark, Optional Snow & Command Palette (Hinglish Notes)

## P1 Mein Kya Upgrade Hua?
- **Visual Audit First:** `base.css`, `App.tsx`, `DashboardView`, `SettingsView`, aur 7 feature views audit karke real defects list kiye (`24` flat nav items, `38` KPI ek hi grid mein, epistemic vs severity color clash, missing `Ctrl+K` launcher, aur unstyled `info-box`).
- **Design Tokens (`tokens.css`):** Ops Center Dark (`#0B0F17`, `#111827`, `#14B8A6`) aur Daylight Light (`#F8FAFC`, `#FFFFFF`, `#0F766E`) — dono mein crisp `>= 4.5:1` contrast, `tabular-nums`, sticky table headers, aur `@media (prefers-reduced-motion: reduce)` safety.
- **Zero New Dependencies:** Inline crisp SVG icons (`Icons.tsx`), geometric **`ThreatNexLogo`** shield/nexus mark, standardized `Badge.tsx` (`Severity`, `TLP`, `Admiralty`, `Epistemic`), `StateViews.tsx`, `SlideOverDrawer.tsx`, `CommandPalette.tsx` (`Ctrl+K`/`Cmd+K`), aur `SnowCanvas.tsx`.
- **Optional Subtle Snow (`SnowCanvas.tsx`):** Default **`none` (Off)** hai. Max `32` slow particles, `pointer-events: none` (clicks block nahi karta), tab hidden hone pe `rAF` pause ho jata hai, aur OS `prefers-reduced-motion: reduce` hone pe automatically suppress ho jata hai.
- **Grouped Sidebar + Lazy Routes:** Sidebar ko **Command**, **Collection**, **Analysis**, **System** mein group kiya + desktop **Collapse Rail** button (React state only, no `localStorage`). `React.lazy` + `Suspense` se main `index.js` chunk `75.25 kB` se ghat kar **`43.82 kB`** reh gaya (`-42%`)!
- **Settings DB Migration `0023`:** Koi nayi table nahi (`TABLE_COUNT` still `33`), bas `user_settings` pe `background_effect` aur `reduced_motion_override` columns + `ck_*` checks add kiye, `FORCE RLS` untouched.

## Next Step
P1 complete & live Neon pe verified (`20261219_0023 (head)`). Agla planned step owner approval ke baad **P2 — Report Studio & Export Engine (M36–M37, migration `0024`)** hai.
