# THREATNEX M05 — Change Log (`feat/m08-m05-audit-and-shell`)

## 2026-12-19 — Initial M05 Responsive Application Shell & Navigation
- **Shell (`frontend/src/app/App.tsx`, `frontend/src/styles/base.css`):** Built responsive desktop sidebar / mobile drawer (backdrop + `Escape` close), top bar (route title, user/role badge, theme toggle, CSRF-protected logout), hash routing (`#/status`, `#/schema`, `#/auth`, `#/users`, `#/audit`), and protected-route gating.
- **Tests:** Added `frontend/tests/AppShell.test.tsx`; updated `SchemaInspectorPanel.test.tsx` to navigate via the sidebar.
- **Security:** Verified zero auth tokens/passwords stored in `localStorage` (`threatnex-theme` only).
