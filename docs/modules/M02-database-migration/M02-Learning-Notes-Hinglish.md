# THREATNEX M02 — Learning Notes (Beginner-Friendly Hinglish)

Yeh guide M02 ke sabhi core database concepts ko simple Hinglish me samjhati hai taaki aap sirf copy-paste na karein, balki har cheez ka **kyun (why)** aur **kaise (how)** samajh sakein.

---

## 1. PostgreSQL Kya Hai?
PostgreSQL ek powerful, open-source **Relational Database Management System (RDBMS)** hai jo bilkul free (₹0) hai aur enterprise/defense cybersecurity tools me globally use hota hai. Yeh aapka data disk par structured tables (rows aur columns) ke roop me safely store karta hai — taaki laptop restart hone par bhi investigations, IOCs, aur reports save rahein.

## 2. THREATNEX Ko Relational Database Kyun Chahiye?
Cyber Threat Intelligence ka data naturally interconnected hota hai:
- Ek **Organization** ke paas kai **Users** hote hain.
- Ek **Investigation** me kai **IOCs**, **Evidence**, **Notes**, aur **MITRE ATT&CK Mappings** judte hain.
Relational database (PostgreSQL) **Foreign Keys**, **Unique Constraints**, aur **Transactions** ke through guarantee karta hai ki data tootega nahi (no orphan records, no half-saved cases). Future me yehi PostgreSQL full-text search (`tsvector`), graph queries (recursive CTEs), aur **Row-Level Security (RLS)** bhi handle karega — bina Elasticsearch ya Neo4j ke extra RAM kharch kiye!

## 3. SQLAlchemy Kya Karta Hai?
SQLAlchemy Python ki sabse trusted database library hai. Yeh do kaam karti hai:
1. **Core / Engine Layer:** PostgreSQL driver (`psycopg` 3) ke through database se connect hota hai aur **Connection Pool** manage karta hai.
2. **ORM Layer:** Python classes ko PostgreSQL tables se jodta hai aur parameterized SQL queries generate karta hai (jisse SQL Injection se bachav hota hai).

## 4. ORM (Object-Relational Mapping) Ka Matlab Kya Hai?
ORM ek bridge hai Python objects aur SQL tables ke beech:
- Python class `Organization` ↔ PostgreSQL table `organizations`
- Python attribute `user.email` ↔ Table column `email`
- Python object instance ↔ Table ki ek row
Isse aapko har chhoti query ke liye raw SQL string jodne ki zaroorat nahi padti, aur TypeScript ki tarah Python me bhi type-safety (`Mapped[UUID]`, `Mapped[str]`) milti hai.

## 5. Alembic Kya Karta Hai?
Alembic SQLAlchemy ka official **schema migration tool** hai. Jaise **Git** aapke source code ka version history track karta hai, waise hi **Alembic** aapke database tables ka version history track karta hai (`alembic_version` table me).

## 6. Database Migrations Kya Hoti Hain?
Sochiye aaj M02 me `users` table me sirf `email` hai. Kal M03 me aapko `password_hash` column add karna hoga.
- **Galat tareeka:** Purani table delete karke nayi bana dena (saara data udd jayega!).
- **Sahi tareeka (Migration):** Ek versioned Python script (`upgrade()` aur `downgrade()`) likhna jo safely naya column add kare bina existing data khoye, aur zaroorat padne par wapas rollback (`downgrade`) kar sake.

## 7. Connection Pooling Kya Hota Hai?
Har HTTP request par naya PostgreSQL TCP connection banana aur band karna bahut slow aur heavy hota hai (especially mechanical HDD par).
**Connection Pool (`QueuePool`)** pehle se kuch connections (`DATABASE_POOL_SIZE=5`) ready rakhta hai:
- Request aati hai → Pool se ek ready connection udhaar milta hai → Query chalti hai → Connection wapas pool me laut jata hai.
- `pool_pre_ping=True` check karta hai ki connection zinda hai ya nahi (stale connection errors rokta hai).
- `pool_recycle=1800` 30 minute baad purane connections ko refresh kar deta hai.

## 8. Database Session Kya Hota Hai?
**Session** ek temporary "workspace / transaction basket" hai ek single request ke liye:
- Request start → `get_db_session` naya session deta hai.
- Aap data read/insert/update karte hain.
- Agar beech me koi error aa jaye → `session.rollback()` saare adhure changes cancel kar deta hai (database clean rehta hai!).
- Request khatam → `finally: session.close()` connection wapas pool ko lauta deta hai.

## 9. Health Checks Database Se Kaise Interact Karte Hain?
THREATNEX me do alag health endpoints hain:
1. **`GET /api/v1/health/live` (Liveness):** Sirf check karta hai ki FastAPI server zinda hai. **Yeh kabhi PostgreSQL ko touch nahi karta.** Agar Postgres band bhi ho, `/live` `200 OK` dega.
2. **`GET /api/v1/health/ready` (Readiness):** Real `SELECT 1` query chala kar PostgreSQL check karta hai:
   - Agar `DATABASE_URL` khaali hai → `200 OK`, `database: "not_configured"` (UI dikhayega **Database Not Configured**).
   - Agar `SELECT 1` pass ho jaye → `200 OK`, `database: "connected"` + latency in ms (UI dikhayega **Connected**).
   - Agar `DATABASE_URL` set hai par Postgres band/galat hai → **`503 Service Unavailable`**, `status: "not_ready"`, `database: "unavailable"` (UI dikhayega **Database Unavailable** — kabhi jhoota "Connected" nahi!).

## 10. Important Commands Aur Unka Matlab
| Command | Kya Karta Hai? |
| :--- | :--- |
| `sudo systemctl status postgresql` | Check karta hai ki Ubuntu par native PostgreSQL chal raha hai ya nahi. |
| `uv sync --dev` | `pyproject.toml` ke hisaab se `.venv` update karta hai aur real `uv.lock` banata hai. |
| `uv run alembic upgrade head` | Sabhi pending migrations ko PostgreSQL me apply karta hai. |
| `uv run alembic current` | Batata hai database abhi kis migration revision par hai. |
| `uv run alembic downgrade -1` | Last migration ko safely reverse karta hai (dev/test DB par use karein). |
| `uv run pytest -v` | Fast unit tests chalata hai (bina PostgreSQL ke). |
| `THREATNEX_TEST_DATABASE_URL=... uv run pytest -v -m postgres_integration` | Live disposable test PostgreSQL par integration test chalata hai. |

## 11. Common Errors Aur Unke Solutions
1. **`DATABASE_URL must use the 'postgresql+psycopg://' dialect`**
   - *Wajah:* Aapne `postgresql://...` likha hai; hum `psycopg` 3 use kar rahe hain.
   - *Fix:* Prefix ko `postgresql+psycopg://` kar dein.
2. **`psycopg.OperationalError: connection failed: Connection refused`**
   - *Wajah:* PostgreSQL service band hai ya port galat hai.
   - *Fix:* `sudo systemctl start postgresql` chalayein aur port `5432` check karein.
3. **`password authentication failed for user "threatnex_app"`**
   - *Wajah:* `.env` ka password aur `CREATE ROLE` ka password match nahi kar raha.
   - *Fix:* Password check karein; agar password me `@`, `#`, ya `%` jaise special characters hon to URL-encode karein (e.g., `@` → `%40`).
4. **`alembic` says `DATABASE_URL is not configured`**
   - *Wajah:* `backend/.env` me `DATABASE_URL=` blank hai.
   - *Fix:* `backend/.env` me valid `DATABASE_URL` set karein.


---

## 12. `v0.2.1` & `v0.2.2` Security + Quality Audit Update (Kya Fix Hua Aur Kya Pending Hai?)

### A. Credential-Leakage Security Fix (`v0.2.1`, Preserved in `v0.2.2`)
- **Problem kya thi?** Jab galat `DATABASE_URL` (jaise `postgresql+psycopg://user:secretpass@/threatnex`) pass hoti thi, Pydantic v2 default error message me poora `input_value` print kar deta tha — jisse password logs/terminal me leak ho sakta tha.
- **Fix kya kiya?**
  1. `SettingsConfigDict` me `hide_input_in_errors=True` set kiya.
  2. `sanitize_validation_error()` helper banaya jo `Settings.__init__` aur `Settings.model_validate` dono se raw `input` ko `"[REDACTED]"` se replace karke naya `ValidationError` raise karta hai (`from None`).
  3. `mask_database_url()` aur `logging.py` dono ko upgrade kiya taaki username aur password dono mask hon (`***:***` / `[REDACTED]`).

### B. `v0.2.2` Code Audit Me Mile Real Defects & Fixes
1. **Ruff `UP017` (`health.py`, `logging.py`):** `pyproject.toml` Python `3.12+` target karta hai, jahan `datetime.timezone.utc` ki jagah modern `datetime.UTC` use karna zaroori hai. Dono files fix kar di gayi hain.
2. **Ruff `I001` (`app/db/__init__.py`):** Import sorting rule ke hisaab se constant `NAMING_CONVENTION` classes (`Base`, `TimestampMixin`) se pehle aana chahiye — fix kar diya gaya.
3. **Frontend Unmount Guard (`SystemStatusPanel.tsx`):** `isMountedRef` add kiya taaki agar component unmount ho jaye aur health request baad me complete ho, to stale React state update na ho; saath hi `as` type cast hata kar clean `getWarningMessage()` switch likha.

### C. Development Sandbox Me Actual Run Kiye Gaye Checks & Results
- **Executed & PASSED:**
  - `config.py` ke saare 17 invalid `DATABASE_URL` credential-leak tests + `model_validate` real **Pydantic `2.14.4`** par execute hokar **PASS** hue (zero leak).
  - `logging.py` (`/usr/bin/python3.11` par `datetime.UTC` ke saath) URI + JSON log redaction **PASS** hua.
  - Sabhi `25` Python files par `ast.parse` aur `py_compile` (Python `3.11.2`) **PASS** hua.
  - Static Ruff rule audit (`UP017`, `I001`, `B904`, line length `<=100`) me **0 issues** bache.
  - `THREATNEX-M02-v0.2.2.zip` integrity (`zipfile.testzip()`) aur zero-secret hygiene check **PASS** hua.
- **Blocked at Original Packaging Time (`NOT TESTED` — Historical Sandbox Snapshot):**
  - Purane offline packaging sandbox me internet (`pypi.org` / `registry.npmjs.org`), `uv`, `node`/`npm`, `pytest`, `ruff`, aur PostgreSQL server available nahi the — isliye us samay lockfiles fabricate nahi kiye gaye. *(Update: `uv.lock`, `package-lock.json`, `uv sync --locked --dev`, aur `npm ci` ab live Git checkout me complete ho chuke hain — neeche Section 13 dekhein.)*

---

## 13. M02 Task 1 Update (2026-12-18) — Real Lockfiles (`uv.lock` & `package-lock.json`) Kyun Zaroori Hain?

- **Lockfile kya hoti hai?**
  - `pyproject.toml` aur `package.json` sirf version *range* batate hain (jaise `fastapi>=0.128.0` ya `vitest: ^3.0.7`).
  - **`uv.lock`** (Python) aur **`package-lock.json`** (Node/npm) har exact resolved package version aur uska cryptographic hash store karte hain — taaki har machine par bilkul same dependencies install hon (*reproducible builds*).
- **`uv sync --locked --dev` aur `npm ci` ka matlab:**
  - Dono commands strictly lockfile ke hisaab se install karte hain. Agar lockfile aur manifest match na karein to ye immediately fail ho jate hain (CI/CD aur security ke liye best practice).
- **Task 1 me kya execute hua (`feat/m02-lockfile-verification` branch):**
  - `backend/uv.lock` (`128K`, `737` lines, `34` packages, **`385` SHA-256 PyPI artifact hashes**, file SHA-256 `bb5d7422...4daaa872`) generate hua aur `uv sync --locked --dev` do baar **PASS** hua (`EXIT_CODE=0`, CPython `3.14.4`, `31` packages installed). Re-verify me `Resolved 34 packages in 1ms`, `Checked 31 packages in 0.77ms`.
  - `frontend/package-lock.json` (`144K`, `4136` lines, `lockfileVersion: 3`, `313` total entries — **`312/312` dependencies me `sha512-` integrity hashes & `registry.npmjs.org` URLs**, file SHA-256 `1c8e22ca...744c176`) generate hua aur `npm ci` do baar **PASS** hua (`EXIT_CODE=0`, `added 262 packages, and audited 263 packages in 3s` on re-verify).
  - **Genuine & Reproducible kaise confirm hua?** Dono lockfiles official registries (`pypi.org` aur `registry.npmjs.org`) se real cryptographic hashes (`sha256` / `sha512`) ke saath generate hui hain aur strict lockfile-only commands (`uv sync --locked --dev` & `npm ci`) bina mismatch error ke pass hue.
  - **Warnings / Audit Findings:** `npm audit` me `3` **dev-only** vulnerabilities mili (`@vitest/mocker` moderate, `vitest`/`tinypool` critical). Ye sirf test runner ke packages hain (production browser bundle ka hissa nahi), aur inka fix breaking jump (`vitest@5.1.2`) maangta hai — isliye bina owner approval ke `npm audit fix --force` nahi chalaya gaya. Saath hi `whatwg-encoding@3.1.1` aur `eslint@9.39.5` ke deprecation warnings aaye; `uv` ne zero warnings diye.
  - **Git Baseline & Commit Reconciliation:** Branch `feat/m02-lockfile-verification` (`origin/main` at `7975d7a` untouched). Commit `955fee5` ne dono lockfiles add kiye (`backend/uv.lock`, `frontend/package-lock.json`), aur commit `a99393a` (full `a99393a0974b...`, *not* `a9993a`) ne docs me SHA-256 hashes & re-verification evidence add kiya.
  - **Version Label Note:** Is Git checkout me `pyproject.toml` aur `package.json` dono `0.2.2` (`M02 bootstrap`, `80` files) par hain. Root `ROADMAP-STATUS.md` alag archive (`THREATNEX-v0.7.1-M04-COMPLETE.zip`, `145` files) ko reference karta hai jo is checkout me nahi hai — isliye version label arbitrarily change nahi kiya gaya.
  - **Next Step (Pending Approval):** PostgreSQL migration tests, `pytest`/`ruff`, aur frontend `tsc`/`eslint`/`vitest`/`vite build` abhi next approved step ke liye pending hain. Risk register (`DEP-001`–`DEP-003`) `M02-Testing-Report.md` Section 2.2 me preserved hai.

---

## 14. M02 Task 2 Update (2026-12-18) — Backend & Frontend QA (Ruff, Pytest, TypeScript, ESLint, Vitest, Vite Build)

- **Ruff (`ruff check` vs `ruff format`) kya karta hai?**
  - `ruff check .` code ki mistakes, unused imports, aur import order (`I001`) pakadta hai.
  - `ruff format --check .` check karta hai ki spacing, blank lines, aur line wrapping clean aur consistent hain ya nahi.
  - **Real catch!** Static audit ne jo missed kar diya tha, live Ruff ne **2 real `I001` import-order issues** (`alembic/env.py`, `20261217_0001_initial_foundation_schema.py`) aur **3 formatting diffs** (`env.py`, `config.py`, `errors.py`) turant pakad liye! Pure formatting fix ke baad dono `EXIT=0` (**All checks passed / 25 files already formatted**). Logic bilkul change nahi hua.
- **Pytest unit tests vs integration tests:**
  - Total **`43`** tests mile: **`42` unit tests** (bina real PostgreSQL ke fast chalte hain) aur **`1` `postgres_integration` test** (jiske liye real disposable `THREATNEX_TEST_DATABASE_URL` chahiye).
  - Unit tests: **`42 passed, 0 failed` (`0.84s`, `EXIT=0`)**.
  - Integration test: **`1 skipped`** kyunki abhi real test PostgreSQL URL configured nahi hai.
  - Post-Ruff full run: **`42 passed, 1 skipped, 2 deprecation warnings` (`0.73s`, `EXIT=0`)** — zero regressions!
- **Pytest ke 2 warnings ka matlab (Errors nahi hain):**
  1. `StarletteDeprecationWarning`: Future me `starlette.testclient` `httpx` ki jagah `httpx2` expect karega.
  2. Alembic `path_separator` warning: `alembic.ini` me optional `path_separator = os` config nahi hai.
- **Frontend ke 4 QA checks (Sab first attempt me PASS!):**
  1. `npx tsc --noEmit` (`EXIT=0`) — TypeScript types compile karke check karta hai bina JS files banaye.
  2. `npm run lint` (`eslint src tests`, `EXIT=0`) — React/TS bugs aur code-style rules check karta hai.
  3. `npm test` (`vitest run`, `EXIT=0`) — `SystemStatusPanel.test.tsx` ke **`5/5` tests pass** (`2.33s`).
  4. `npx vite build` (`EXIT=0`) — Production-ready bundle `dist/` me banata hai (`index.html` `0.61 kB`, CSS `3.71 kB`, JS `231.33 kB` / gzip `72.01 kB`).
- **Security Check (`npm audit`):** Exact same `3` dev-only findings (`DEP-001`–`DEP-003`: `@vitest/mocker`, `vitest`, `tinypool`). **0 new vulnerabilities.** `npm audit fix --force` nahi chalaya gaya.
- **M02 abhi `COMPLETE` kyun nahi hai?** Live PostgreSQL par Alembic `upgrade -> downgrade -> upgrade` round-trip aur `postgres_integration` test abhi run nahi hue hain — jab tak wo pass na hon, M02 `IN PROGRESS` hi rahega!

---

## 15. M02 Task 3 Phase 1 Update (2026-12-18) — PostgreSQL Inspection & Offline Alembic DDL

- **Machine par PostgreSQL check kiya to kya mila?**
  - `psql`, `pg_isready`, `postgres`, aur `postgresql.service` installed **nahi** hain (sirf `libreoffice-sdbc-postgresql` mila, jo database server nahi hai).
  - Port `5432` band hai, `DATABASE_URL` / `THREATNEX_TEST_DATABASE_URL` set nahi hain, aur `backend/.env` file exist nahi karti.
  - `sudo -n true` ne password maanga (`SUDO_NOPASSWD=NO`), isliye agent bina owner permission/password ke native PostgreSQL install nahi kar sakta (aur Docker prohibited hai).
- **Ubuntu `26.04.1 LTS` ke liye important install note:**
  - `apt` me **`postgresql` (`18+290ubuntu1`)** available hai.
  - **`postgresql-contrib` ka candidate Ubuntu `26.04` me nahi hai** (`Candidate: (none)`) — isliye install command sirf `sudo apt update && sudo apt install -y postgresql` hogi. (`gen_random_uuid()` PG 13+ me built-in hota hai.)
- **Offline Alembic dry-run (`alembic upgrade head --sql`) kya karta hai?**
  - Bina real database connect kiye wo exact SQL print kar deta hai jo migration chalne par run hoga (`ALEMBIC_OFFLINE_EXIT=0`).
  - **Ek real chhota finding mila (Ab Fixed!):** `NAMING_CONVENTION` (`ck_%(table_name)s_%(constraint_name)s`) ki wajah se migration file me check constraint names do baar prefix ho gaye the (`ck_organizations_ck_organizations_*`, `ck_users_ck_users_*`), jabki `app/db/models.py` already short names (`name_not_blank`, `slug_normalized`, `email_normalized`) use kar raha tha.
  - **Fix:** `20261217_0001_initial_foundation_schema.py` me sirf 3 constraint names ko short kar diya gaya. Ab Alembic DDL aur SQLAlchemy ORM metadata bilkul match karte hain: `ck_organizations_name_not_blank`, `ck_organizations_slug_normalized`, `ck_users_email_normalized`!
  - **Re-Verification:** `alembic upgrade head --sql` (`EXIT=0`), `alembic downgrade 20261217_0001:base --sql` (`EXIT=0`), `ruff check .` (`EXIT=0`), `ruff format --check .` (`EXIT=0`), aur `pytest -v` (`42 passed, 1 skipped, 2 warnings`, `EXIT=0`).

---

## 16. M02 Neon `m02-test` Verification Update (2026-12-19) — Scheme Fix & DNS `REFUSED` Blocker

- **Dialect fix kyun zaroori tha?**
  - Neon `postgresql://...` URL deta hai, par THREATNEX ka `config.py` SQLAlchemy + `psycopg` 3 ke liye **`postgresql+psycopg://`** prefix require karta hai.
  - `backend/.env.neon-test` (mode `600`, Git-ignored, direct host without `-pooler`, DB `neondb`) me sirf prefix update kiya gaya; password/host/SSL params bilkul safe aur unchanged rahe.
- **Bash `source` trap (important learning!):**
  - Agar `.env` file me URL query params (`&channel_binding=require`) bina quotes ke hon, to bash `source` command `&` par break ho jaata hai! Isliye `.env.neon-test` ko Python se safely line-by-line parse kiya gaya.
- **Live connection kyun fail hua?**
  - `DatabaseManager` aur `pytest -m postgres_integration` (`PYTEST_PG_EXIT=1`) dono ne safely connect try kiya (zero credential leak!), par DNS error mila: **`server or network returned error: REFUSED`** local router DNS (`192.168.29.1` / IPv6) se.
  - `neon.tech`, `console.neon.tech`, aur `github.com` resolve ho rahe hain — sirf `*.aws.neon.tech` endpoint hostname ko local DNS refuse kar raha hai (ya endpoint rename/delete verify karna hoga).
- **Alembic round-trip status:** `NOT RUN` (jab tak connectivity pass na ho, destructive round-trip start nahi kiya jata).
- **Ruff & unit pytest:** `ruff check` (`EXIT=0`), `ruff format --check` (`EXIT=0`), `pytest -v` (`42 passed, 1 skipped`, `EXIT=0`).
- **Safety note:** `backend/neon-download.txt` Git-ignored nahi hai — use securely delete karein ya repo se bahar rakhein! *(Update: ab file remove ho chuki hai.)*

---

## 17. M02 Task B Update (2026-12-19) — Safe Verification Script, Backup/Restore & Preview Refresh

- **`scripts/verify-m02.sh` me kya fix hua?**
  - Pehle script `source backend/.env.test` use karta tha — agar Neon URL me `&channel_binding=require` ho to bash `&` par break ho jata hai aur credentials risk me aa sakte hain.
  - Ab Python ka safe line-by-line parser (`read_env_value_safe`) + URL validator (`validate_postgres_url_safe`) use hota hai jo password print kiye bina scheme (`postgresql+psycopg://`), unencoded `@`, missing host/DB, aur `-pooler` warning check karta hai.
  - Silent `sudo service postgresql start` hata diya gaya, `uv lock` ki jagah strict `uv sync --locked --dev` / `uv run --locked` use hota hai, aur temporary log file `mktemp` se safely banti hai.
  - `verify-m02.sh --validate-env-only` se bina database touch kiye safe offline validation test kiya ja sakta hai (`6/6` cases PASS).
- **Backup & Restore (`M02-Backup-Restore-Guide.md`) kyun zaroori hai?**
  - Database crash ya galat migration se bachne ke liye `pg_dump -Fc` (recommended compressed custom format) aur `pg_dump -Fp` (plain SQL) ke exact steps, `sha256sum` integrity check, `pg_restore --list`, aur disposable DB par restore verify karne ka checklist likha gaya hai.
  - Live PostgreSQL na hone ki wajah se ye commands abhi sirf documented hain — tested tabhi maani jayengi jab real PostgreSQL par run hongi.
- **M02 Preview (`THREATNEX-M02-Preview.html`) refresh:**
  - Ab preview actual `a3ed3ef` UI se match karta hai: **System & Database Status**, **Schema & Migration Inspector**, **`organizations` / `users` tabs**, exact fixed `ck_*` constraints, masked pool config, **Dark/Light theme toggle**, aur simulated states — zero external CDNs, zero `innerHTML`, aur zero fake live DB results!
- **All Task B Checks:** Ruff (`EXIT=0`), `pytest` (`44 passed, 1 skipped, 1 warning`), `tsc` (`EXIT=0`), `eslint` (`EXIT=0`), `vitest` (`9/9`), `vite build` (`EXIT=0`).
- **M02 Status:** Abhi bhi **`IN PROGRESS`** — live PostgreSQL round-trip, `postgres_integration`, aur backup/restore execution pending hain.
- **RLS aur Auth tables abhi kyun nahi dikh rahe?**
  - Is `0.2.2` M02 checkout me sirf foundation tables (`organizations` aur `users`) hain. Password hashing, sessions, audit log, aur RLS policies M03/M04/M08 me aati hain.
- **Next Step:** Owner native PostgreSQL 18 install karein, disposable test role/DB banayein, aur `THREATNEX_TEST_DATABASE_URL` locally export karein — uske baad Phase 3 (`upgrade head` → `downgrade base` → `upgrade head`) aur Phase 4 (`pytest -m postgres_integration`) run honge.
