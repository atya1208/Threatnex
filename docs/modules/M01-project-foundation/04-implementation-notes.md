# M01 — Implementation Notes (Beginner-Friendly Hinglish)

## 1. Package & Execution Reality
Ye project files ek downloadable ZIP (`THREATNEX-M01-v0.1.zip`) me pack ki gayi hain kyunki AI session ke paas aapke Ubuntu laptop ke filesystem ka direct access nahi tha. Isliye `uv sync`, `npm install`, `pytest`, `vitest`, aur `vite build` aapko apne Ubuntu terminal me run karne honge.

## 2. Important Bug Fix — `RequestContextMiddleware` (`backend/app/core/middleware.py`)
Initial draft me `RequestContextMiddleware` ko Starlette ke `BaseHTTPMiddleware` par likha gaya tha, jisme 3 subtle bugs the:
1. **Unhandled 500 me `request_id` lost ho jata tha:** Jab koi route unhandled exception throw karta tha, `finally` block `request_id_ctx.reset(token)` kar deta tha *us se pehle* ki Starlette ka outer `ServerErrorMiddleware` (`unhandled_exception_handler`) chale. Result: 500 JSON response me `request_id: "-"` chala jata.
2. **Failed request ka HTTP log miss ho jata tha:** Exception raise hone par `duration_ms` aur `status_code: 500` ka structured access log emit nahi hota tha.
3. **Double `ContextVar` set/reset hack + `BaseHTTPMiddleware` overhead:** `BaseHTTPMiddleware` internally extra task group spawn karta hai jo `ContextVar` aur exception wrapping me issues la sakta hai.

**Fix Applied:**
- `RequestContextMiddleware` ko **pure ASGI middleware** me rewrite kiya gaya hai.
- `request_id` ko `scope["state"]["request_id"]` (i.e. `request.state.request_id`) par bhi save kiya gaya hai aur `errors.py` me `_resolve_request_id(request)` pehle `request.state.request_id` read karta hai — so 500 response header aur JSON body dono me exact `request_id` preserve hota hai.
- `except Exception` block structured `http_request_error` log (with `duration_ms` aur `exception_type`) emit karke exception ko clean re-raise karta hai, aur `finally` sirf ek baar `request_id_ctx.reset(token)` karta hai.
- Naya regression test file `backend/tests/test_middleware.py` add kiya gaya hai jo invalid header replacement aur 500 unhandled exception ID preservation dono verify karta hai.

## 3. Exact Commands & Unka Matlab (Ubuntu Terminal)
```bash
# ZIP extract karo home directory me (threatnex/ folder ban jayega)
unzip THREATNEX-M01-v0.1.zip -d ~
cd ~/threatnex

# Step 1: Missing user-space tools install karo (no sudo required)
curl -LsSf https://astral.sh/uv/install.sh | sh
source "$HOME/.local/bin/env" 2>/dev/null || export PATH="$HOME/.local/bin:$PATH"

curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh | bash
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && \. "$NVM_DIR/nvm.sh"
nvm install --lts

# Step 2: Backend environment setup (uv.lock + .venv banata hai)
cd ~/threatnex/backend
cp -n .env.example .env
uv sync --dev

# Step 3: Frontend dependencies install (package-lock.json banata hai)
cd ~/threatnex/frontend
cp -n .env.example .env
npm install

# Step 4: Sabhi automated checks ek saath chalao (ruff, pytest, tsc, eslint, vitest, vite build)
cd ~/threatnex
./scripts/check-all.sh
```

## 4. Files Included in Package
- Root: `.gitignore`, `.editorconfig`, `README.md`, `.github/.gitkeep`
- Scripts: `scripts/dev-backend.sh`, `scripts/dev-frontend.sh`, `scripts/check-all.sh`
- Backend: `pyproject.toml`, `.env.example`, `app/main.py`, `app/core/{config,logging,middleware,errors}.py`, `app/api/v1/{router,health}.py`, `app/modules/__init__.py`, `tests/{test_config,test_logging,test_health,test_middleware}.py`
- Frontend: `package.json`, `tsconfig.json`, `vite.config.ts`, `eslint.config.js`, `.env.example`, `index.html`, `src/{main.tsx,app/App.tsx,lib/env.ts,lib/apiClient.ts,styles/base.css,features/system-status/{types.ts,SystemStatusPanel.tsx}}`, `tests/{setup.ts,SystemStatusPanel.test.tsx}`
- Docs: `docs/architecture/hybrid-multi-tenant-baseline.md`, `docs/templates/module-doc-template.md`, and all 9 files in `docs/modules/M01-project-foundation/`.

## 5. Errors & Fixes Log (Local Execution)
- *(Local Ubuntu execution ke baad yahan actual terminal errors aur unke fixes record karein.)*
