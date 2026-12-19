# THREATNEX M05 — Application Shell & Navigation Architecture

| Field | Value |
| :--- | :--- |
| **Module** | **M05 — Application Shell & Navigation** |
| **Branch** | `feat/m08-m05-audit-and-shell` (from `feat/m04-rbac-rls` @ `5fe3199`) |
| **Routing** | Lightweight hash routing (`#/status`, `#/schema`, `#/auth`, `#/users`, `#/audit`) — zero extra router dependencies, works offline |

---

## 1. Layout & Controls (`frontend/src/app/App.tsx` + `base.css`)
- **Responsive Left Sidebar (Desktop) & Slide-Over Drawer (Mobile `<= 860px`):** Backdrop, Close button, and `Escape`-key dismissal.
- **Top Bar:** Mobile Menu button, active view title/subtitle, authenticated email + role badge, **Dark/Light Theme Toggle** (`localStorage` key `threatnex-theme` ONLY), and **Sign Out** button (`X-CSRF-Token`).
- **Protected Routes:** `#/users` and `#/audit` display an `"Authentication Required"` prompt with a direct `Go to Sign In` button whenever signed out; sidebar displays `Locked` badges while unauthenticated.
- **Integrated Modules:** `SystemStatusPanel` (M02), `SchemaInspectorPanel` (M02), `AuthPanel` (M03), `UsersManagementView` (M04), and `AuditLogView` (M08).
- **Security Guarantee:** Zero auth tokens, session IDs, CSRF tokens, or passwords are stored in `localStorage`.
