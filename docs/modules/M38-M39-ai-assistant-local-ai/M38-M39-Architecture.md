# M38 & M39 — AI Research Assistant & Local AI Integration: Architecture Brief

| Field | Value |
| :--- | :--- |
| **Modules** | M38 (AI Research Assistant) & M39 (Local AI Integration) (`P6.3`) |
| **Branch** | `feat/m38-m39-ai-assistant-local-ai` (stacked on `feat/m29-threat-correlation-engine` @ `9f05e69`) |
| **Migration** | `20261219_0030_ai_assistant_local_ai.py` (`TABLE_COUNT: 51 -> 53`) |
| **Dependencies** | Zero new Python or npm dependencies (reuses `httpx`, M16 `normalizer.py`, M19 `defang_value`, M09 `ssrf.py`, P5 env-var helpers) |

## 1. Database Schema (`20261219_0030`)
Both tables are strictly org-private with `ENABLE` + `FORCE ROW LEVEL SECURITY` (`*_tenant_isolation`, `FOR ALL`):
- **`ai_provider_configs`**: Stores org-scoped settings for `offline_deterministic` (enabled default), `ollama_local` (disabled default), `openai_compatible_local` (disabled default), and `external_openai_compatible` (disabled default). Stores ONLY uppercase env-var references (`secret_env_var_name`, regex `^[A-Z][A-Z0-9_]{2,63}$`), never raw API keys. Resource guards: `timeout_seconds` (`1..120`), `max_input_chars` (`500..32000`), `max_output_tokens` (`64..4096`), `allow_confidential_tlp`.
- **`ai_assistant_runs`**: Audit & draft lifecycle table storing `task_type`, `provider_key`, `execution_mode`, `source_citations`, `input_classification`, `input_sha256`, truncated `input_preview` (`<=500`), `external_data_confirmed`, `status`, `output_text`, `structured_output`, `epistemic_label` (`hypothesis` | `analyst_assessment`), `is_ai_generated`, `review_status` (`draft_unreviewed` | `accepted_as_assessment` | `rejected`).

## 2. Provider & Safety Architecture (`backend/app/modules/ai_assistant/`)
- **`providers.py`**: `OfflineDeterministicAdapter`, `OllamaLocalAdapter` (strict loopback `http://` on `localhost|127.0.0.1|::1` with explicit port, `stream: false`, `num_predict`), and `OpenAICompatibleAdapter` (loopback or HTTPS-only external w/ M09 SSRF guard and `bearer_env` header).
- **`grounding.py`**: Org-scoped read-only context loader for `intel_item`, `certin_advisory`, `ioc`, `threat_actor`, `malware`, `campaign`, `vulnerability`, `hunt_case`, and `report`, plus M28 MITRE label lookup.
- **`service.py` / `router.py`** (mounted at `/api/v1/ai-assistant`, `enforce_csrf=True` on all mutations):
  - External privacy consent gate (`409 EXTERNAL_AI_CONSENT_REQUIRED` without `confirm_external_data=true`).
  - Confidential TLP gate (`409 CONFIDENTIAL_TLP_BLOCKED` on `tlp_amber_strict`/`tlp_red` when disallowed).
  - Full disablement independence (`503` on `/run` when all providers disabled; core workflows stay healthy).
  - Graceful fallback (`fallback_offline` when local LLM unreachable and `fallback_to_offline=true`).
  - Human review lifecycle (`draft_unreviewed -> accepted_as_assessment | rejected`).
  - `send-to-report` allowed ONLY on `draft` `threat_reports` (`409` otherwise).
- **Dashboard Hook**: `ai_drafts_pending_review` and `local_ai_status`.

## 3. Frontend (`frontend/src/features/ai-assistant/AiAssistantView.tsx`)
- Lazy route `#/ai-assistant` under `Analysis` group (`p6-ai` chunk), automatically indexed in Ctrl+K `CommandPalette`.
- AI Safety & Optionality Banner, provider & local AI controls (zero raw API key inputs), Assistant Workbench, External AI Privacy Consent Modal, Draft Review Queue w/ non-clickable defanged `<code>` IOCs, safe `rel="noopener noreferrer"` citations, and viewer read-only mode.
