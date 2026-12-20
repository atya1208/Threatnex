# THREATNEX — M16 Content Processing Engine Architecture

## Overview
M16 adds a deterministic, offline-safe **Content Processing Engine** (`PROCESSOR_VERSION = "m16.1"`) that normalizes raw ingested intelligence items and extracts candidate CTI metadata **without** modifying original source provenance or calling external AI/network services.

- **Branch:** `feat/m16-content-processing` (stacked on `feat/m15-intelligence-search` @ `20f79a4`)
- **Migration:** `20261219_0011_content_processing.py` (`down_revision = "20261219_0010"`)
- **Budget / Stack:** ₹0, Modular Monolith, pure Python stdlib + SQLAlchemy 2.x + PostgreSQL (zero Docker, Redis, Kafka, Elasticsearch, Celery, or external AI APIs).

## Database Schema Changes (`20261219_0011`)

### Extended `intelligence_items` Derived Columns
Original provenance columns (`title`, `summary`, `canonical_url`, `source_name_snapshot`, `published_at`, `collected_at`, `content_hash`, `epistemic_label`) remain strictly immutable.

| Column | Type | Constraint / Default | Purpose |
| :--- | :--- | :--- | :--- |
| `normalized_title` | `TEXT` | nullable | NFKC + control-char/HTML stripped title |
| `cleaned_text` | `TEXT` | nullable | NFKC + control-char/HTML stripped summary text |
| `normalized_fingerprint` | `VARCHAR(64)` | `ck_intelligence_items_normalized_fingerprint_hex` (nullable or lowercase 64-hex SHA-256) | Deterministic fingerprint for M17 deduplication |
| `extracted_iocs` | `JSONB` | NOT NULL, default `{"ipv4":[],"domains":[],"urls":[],"hashes":[],"emails":[]}` | Candidate IOC lists |
| `mitre_techniques` | `JSONB` | NOT NULL, default `[]` | Normalized `T\d{4}(\.\d{3})?` IDs |
| `word_count` | `INTEGER` | NOT NULL, default `0`, `ck_intelligence_items_word_count_non_negative` | Word count of `cleaned_text` |
| `processing_status` | `VARCHAR(16)` | NOT NULL, default `'pending'`, `ck_intelligence_items_processing_status_valid` | `pending`, `processed`, or `failed` |
| `processor_version` | `VARCHAR(32)` | nullable | Version tag (`m16.1`) |
| `processed_at` | `TIMESTAMPTZ` | nullable | UTC processing timestamp |

New indexes: `ix_intelligence_items_processing_status`, `ix_intelligence_items_normalized_fingerprint`.

### New `content_processing_runs` Table
Tracks batch processing runs (`pending`, `reprocess_all`, `single_item`) under hybrid multi-tenancy:
- `ENABLE` + `FORCE ROW LEVEL SECURITY` with 4 policies (`content_processing_runs_read`, `_insert`, `_update`, `_delete`): read shared + own org; write own org or `admin` for shared.
- `6` explicit `ck_*` check constraints (mode, status, non-negative counts/duration) and `2` indexes (`organization_id`, `started_at`).

## Backend Components (`backend/app/modules/processing/`)
- `normalizer.py`: Pure offline function `process_content(title, summary)`:
  - Unicode `NFKC` normalization, control-char stripping, HTML stripping via M12 `strip_html_to_text`, whitespace collapse.
  - In-memory refanging (`hxxp`/`hxxps`, `[:]`, `[@]`, `[.]`, `(.)`, `{.}`) strictly for extraction.
  - Validated IPv4 (`0–255` octets), lowercase domains (excluding common file extensions like `.exe`/`.pdf`/`.dll`), HTTP(S) URLs, MD5/SHA-1/SHA-256 hashes, emails, uppercase `CVE-YYYY-NNNN+`, and MITRE ATT&CK `T\d{4}(\.\d{3})?` IDs.
  - Deterministic SHA-256 `normalized_fingerprint` over lowercased `normalized_title + "\n" + cleaned_text`.
- `service.py`: `apply_processing_to_item` (provenance untouched, merges CVEs safely) and `run_batch_processing` (creates `ContentProcessingRun` + `processing.run_completed` redacted audit event).
- `router.py` (`/api/v1/processing`):
  - `POST /preview` — stateless dry-run (`max_length=20000`, `extra="forbid"`, CSRF + `INTEL_READ`, zero DB writes)
  - `POST /run` — batch pending/reprocess-all (`extra="forbid"`, CSRF + `CASES_MANAGE`)
  - `POST /items/{id}` — single-item reprocess (CSRF + `CASES_MANAGE`, `admin` required for shared items, `processing.item_processed` audit event)
  - `GET /items` — filterable item list with `status_counts`
  - `GET /runs` — recent run history
- **M12 Integration:** `backend/app/modules/feeds/service.py` automatically runs `process_content` during ingestion; unexpected failures mark `processing_status='failed'` without dropping raw items.
- **M06 Dashboard Integration:** Added `processed_intel_items` and `pending_processing_items` KPIs.

## Frontend (`frontend/src/features/processing/ProcessingView.tsx`)
- Protected route `#/processing` inside M05 shell.
- Status summary cards (`Processed`, `Pending`, `Failed`), batch controls (`Process Pending`, `Reprocess All` — hidden for viewers).
- Dry-Run Content Normalizer & Metadata Extractor form with CSRF header.
- Split view showing **Original Provenance** (safe `http(s)` link with `rel="noopener noreferrer"`) vs **Extracted Candidate Metadata** (rendered strictly as defanged plain-text badges — **never** auto-linked, zero `innerHTML`, zero tokens in `localStorage`).
- Recent Processing Runs table.
