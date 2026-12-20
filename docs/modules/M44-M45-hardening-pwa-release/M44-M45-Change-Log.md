# M44 & M45 — Security Hardening & PWA Release: Change Log

## `2026-12-20` — Final Slice M44–M45 (`feat/m44-m45-hardening-pwa-release`)
- Tightened `Referrer-Policy` to `no-referrer` in `backend/app/modules/security/headers.py` (and updated `test_security_foundation.py`).
- Added application-level duplicate guard (`409 Conflict`) in `backend/app/modules/mitre/service.py` (`create_mitre_mapping`).
- Added `backend/tests/test_security_hardening.py` (strict headers, programmatic route auth/CSRF check, duplicate guard, secret redaction).
- Added `frontend/public/manifest.webmanifest`, `frontend/public/icons/threatnex-icon.svg`, and network-only-for-`/api/` `frontend/public/sw.js`.
- Wired manifest/icon in `frontend/index.html`, safe prod SW registration in `frontend/src/main.tsx`, and updated footer in `frontend/src/app/App.tsx`.
- Added `frontend/tests/PwaRelease.test.tsx`.
- Created `docs/RELEASE-READINESS-v1.0.md` and updated `docs/ROADMAP-STATUS.md`.
