#!/usr/bin/env python3
"""Cross-OS single-command desktop launcher for THREATNEX (Windows / macOS / Linux)."""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
BACKEND_DIR = ROOT / "backend"
DIST_DIR = ROOT / "frontend" / "dist"


def _check_python() -> None:
    if sys.version_info < (3, 11):
        raise SystemExit(
            f"Python 3.11+ required (found {sys.version_info.major}.{sys.version_info.minor})."
        )


def _check_postgres() -> None:
    db_url = os.getenv("DATABASE_URL", "")
    if not db_url:
        print("[THREATNEX] DATABASE_URL not set; skipping PostgreSQL port probe.")
        return
    parsed = urlparse(db_url.replace("postgresql+psycopg://", "postgresql://"))
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 5432
    try:
        with socket.create_connection((host, port), timeout=2.0):
            print(f"[THREATNEX] PostgreSQL reachable at {host}:{port}")
    except OSError as exc:
        print(f"[THREATNEX] WARNING: PostgreSQL unreachable at {host}:{port} ({exc})")


def _open_browser_later(url: str) -> None:
    time.sleep(1.5)
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main() -> None:
    _check_python()
    _check_postgres()

    host = os.getenv("THREATNEX_HOST", "127.0.0.1")
    port = int(os.getenv("THREATNEX_PORT", "8000"))
    url = f"http://{host}:{port}"

    sys.path.insert(0, str(BACKEND_DIR))
    os.chdir(BACKEND_DIR)

    if DIST_DIR.is_dir():
        print(f"[THREATNEX] Frontend build detected at {DIST_DIR}")
    else:
        print(
            "[THREATNEX] Note: frontend/dist not found. Run 'npm run build' in frontend/ "
            "or start Vite dev server separately."
        )

    print(f"[THREATNEX] Starting server on {url} ...")
    threading.Thread(target=_open_browser_later, args=(url,), daemon=True).start()

    import uvicorn

    uvicorn.run("app.main:create_app", factory=True, host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
