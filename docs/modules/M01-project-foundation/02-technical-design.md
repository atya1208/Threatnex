# M01 — Project Foundation: Technical Design Document

## 1. Architecture Overview (Hinglish Explanation)
- **Modular Monolith:** Ek FastAPI process (`127.0.0.1:8000`) + ek React/Vite dev server (`127.0.0.1:5173`). Native Ubuntu PostgreSQL M02 me add hoga (no Docker) taaki 8 GB RAM aur mechanical HDD par system smooth chale.
- **Dependency Management:**
  - Backend: `uv` + `pyproject.toml` → local `uv sync --dev` isolated `.venv` aur exact `uv.lock` banayega bina system Python 3.14.4 ko disturb kiye.
  - Frontend: `npm` + `package.json` → local `npm install` exact `package-lock.json` banayega.
- **Relative API Path Strategy (`/api/v1`):** Frontend kabhi bhi local machine paths ya hardcoded `http://127.0.0.1:8000` bake nahi karta. Vite dev proxy `/api` ko local backend par forward karta hai; future production me HTTPS reverse proxy same path handle karega.

## 2. Backend Design Details
- **`create_app()` Factory (`app/main.py`):** Har `pytest` run ko clean isolated app instance milta hai.
- **Typed Config (`app/core/config.py`):** `pydantic-settings` with `THREATNEX_` prefix, loopback default (`127.0.0.1`), port range validation (`1024–65535`), aur explicit CORS allowlist (wildcard `*` rejected).
- **Pure ASGI `RequestContextMiddleware` (`app/core/middleware.py`):**
  - Client `X-Request-ID` validate karta hai (safe regex `^[A-Za-z0-9._-]{1,64}$`), warna naya UUID4 banata hai.
  - `scope["state"]["request_id"]` aur `request_id_ctx` dono set karta hai taaki outer `ServerErrorMiddleware` (500 handler) ko bhi wahi exact `request_id` mile.
  - Normal request (`info`) aur unhandled exception (`error` with `duration_ms` & `exception_type`) dono ko structured JSON me log karta hai, aur `finally` me `ContextVar` ko ek hi baar safely reset karta hai.
- **Normalized Errors (`app/core/errors.py`):** `404`, `422`, aur `500` sab uniform `{error: {code, message, request_id}}` return karte hain bina traceback ya secret leak kiye.
- **Health Contracts (`app/api/v1/health.py`):**
  - `GET /api/v1/health/live` → `app`, `version`, `environment`, `status: "ok"`, `timestamp_utc`, `request_id`.
  - `GET /api/v1/health/ready` → `status: "ready"`, `checks: {config: "ok", database: "not_configured"}`, `timestamp_utc`, `request_id`.

## 3. Cross-Platform Frontend Design
- Single React + TypeScript codebase (`frontend/src/`).
- Fluid responsive CSS (`min()`, `clamp()`, `100dvh`), automatic dark/light `prefers-color-scheme`, minimum `44x44px` touch buttons, semantic `<header>/<main>/<footer>/<section>`, `aria-live="polite"` status badge, aur `role="alert"` error box.
- No sensitive data stored in `localStorage`/`sessionStorage`; no secrets in `VITE_*`.
