# THREATNEX — Product Licensing & Governance Workflow

Version: `v2.0.1`  
Status: Baseline Governance Policy (Proprietary Commercial Software)

---

## 1. Proprietary Commercial License Terms

THREATNEX is proprietary commercial software. Source code, schemas, UI design tokens, report templates, and documentation may not be redistributed, sublicensed, or resold without written authorization from the THREATNEX license owner.

---

## 2. Supported Delivery Models

| Model | Hosting & Isolation | License Verification | Database & Secrets |
| :--- | :--- | :--- | :--- |
| **Hosted SaaS** | Multi-tenant cloud with PostgreSQL `FORCE RLS` (`NOBYPASSRLS`) | Server-side org entitlement | Managed PG; env-injected `THREATNEX_MASTER_KEY` |
| **Single-Tenant** | Dedicated VPC / instance per customer | Signed Ed25519 license token | Dedicated PG; customer-scoped env file (`0600`) |
| **On-Prem** | Customer Ubuntu/Linux server (air-gapped compatible) | Offline Ed25519 license token (`app/core/licensing.py`) | Self-hosted PG; local offline/BYO AI |

---

## 3. 7-Step Licensing Workflow

1. **Qualification & Scoping:** Confirm delivery model (Hosted SaaS / Single-Tenant / On-Prem), seat count (`max_users`), and enabled module scope.
2. **Terms & DPA Acceptance:** Execute commercial agreement, TLP/confidentiality terms, and feed-redistribution acknowledgment.
3. **Provisioning Request:** Generate customer identifier, tenant org UUID, and environment target.
4. **Keypair & Token Issuance:** Issue an Ed25519-signed offline license token with explicit `client_name`, `plan`, `max_users`, `expires_at`, and `enabled_modules` (`app/core/licensing.py`).
5. **Secure Deployment & Verification:** Deliver public key and token over an out-of-band secure channel; never commit license secrets or private signing keys to git.
6. **Operational Monitoring & Renewal:** Track expiry ahead of `expires_at`; renew by issuing a replacement signed token without altering the PostgreSQL schema or RLS policies.
7. **Revocation / Offboarding:** Disable access, rotate customer `THREATNEX_MASTER_KEY` if applicable, and run final `threatnex-db-sop.sh backup` before decommissioning.

---

## 4. AI Assistive-Only & BYO-Key Rules

- AI features operate strictly in **assistive mode** with human-in-the-loop analyst review before publishing, reporting, or taking external action.
- Default operation is **local/offline** (e.g., Ollama / zero-key passive mode).
- Optional external AI and enrichment providers use **Bring-Your-Own-Key (BYO-Key)** configured exclusively via server-side environment variables encrypted at rest with AES-256-GCM (`app/core/crypto_vault.py`). Raw API keys are never exposed to the frontend or returned in API responses.

---

## 5. Feed Redistribution & Attribution Rules

- Third-party threat intelligence feeds remain governed by their upstream terms (see [FEED-TERMS-REGISTER.md](./FEED-TERMS-REGISTER.md)).
- Attribution, source provenance, timestamps, and TLP classification (`TLP:RED` hard block, `TLP:AMBER` default gate) must be preserved in exports and briefings.
- Public India Digital Public Infrastructure context sources (Tier 6) strictly enforce `pii_prohibited: true`.

---

## 6. Canonical Licensing Statement

> THREATNEX is licensed, not sold. Authorized use is limited to the scope, seat count, delivery model, and validity period specified in the active THREATNEX commercial agreement and signed license entitlement. External intelligence feeds, advisories, and enrichment outputs remain the property of their respective providers and are subject to upstream attribution, retention, and redistribution restrictions.
