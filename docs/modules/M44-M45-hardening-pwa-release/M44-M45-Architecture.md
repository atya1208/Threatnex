# M44 & M45 — Security Hardening & PWA Release: Architecture Brief

| Field | Value |
| :--- | :--- |
| **Modules** | M44 (Security Hardening & OWASP Readiness) & M45 (PWA Release & Offline App Shell) (`P6.6`) |
| **Branch** | `feat/m44-m45-hardening-pwa-release` (stacked on `feat/m42-m43-analytics-notifications` @ `31ef138`) |
| **Schema Head** | `20261219_0032` (`57` tables — zero new migration required) |
| **Dependencies** | Zero new Python or npm dependencies |

## 1. M44 — Security Hardening
- **`SecurityHeadersMiddleware`** (`backend/app/modules/security/headers.py`): Tightened `Referrer-Policy` to `no-referrer`; enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Content-Security-Policy` with `frame-ancestors 'none'`, and `Strict-Transport-Security` in production.
- **MITRE Mapping Duplicate Guard** (`backend/app/modules/mitre/service.py`): Rejects duplicate `(organization_id, technique_id, entity_type, target_fk)` mappings with `409 Conflict` without modifying migration `0028`.
- **Programmatic Route Audit** (`backend/tests/test_security_hardening.py`): Iterates all registered `/api/v1/*` routes verifying auth dependencies and CSRF/auth rejection on every mutating endpoint.

## 2. M45 — PWA Release & Safe Offline App Shell
- **`frontend/public/manifest.webmanifest`**: Standalone installable manifest (`#0b1220` theme/background, static SVG shield icon `/icons/threatnex-icon.svg`).
- **`frontend/public/sw.js`**: Zero-dependency service worker caching ONLY static shell assets (`/`, `/index.html`, `/manifest.webmanifest`, `/icons/threatnex-icon.svg`, versioned `/assets/*`). Explicitly bypasses cache for ALL `/api/` requests, non-GET requests, and cross-origin requests.
- **`frontend/src/main.tsx`**: Registers `/sw.js` only in production (`import.meta.env.PROD && "serviceWorker" in navigator`).
