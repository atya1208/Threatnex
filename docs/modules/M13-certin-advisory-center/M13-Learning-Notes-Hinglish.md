# M13 — CERT-In Advisory Center (Learning Notes — Hinglish)

## Blueprint Correction (Bahut Zaroori!)
Authoritative roadmap (`THREATNEX_Complete_Product_Roadmap_v1.0.docx`) ke hisab se Phase 2 (`M11–M18`) ke exact naam:
- `M11` — Intelligence Source Registry
- `M12` — Threat Intelligence Feed Engine
- `M13` — **CERT-In Advisory Center** *(normalization nahi!)*
- `M14` — Global Intelligence Feed
- `M15` — Intelligence Search Engine
- `M16` — Content Processing Engine
- `M17` — Deduplication & Correlation
- `M18` — Intelligence Bookmark & Archive

## Yeh Module Kya Karta Hai?
`CERT-In Advisory Center (M13)` Indian CERT-In advisories (`CIVN`, `CIAD`, `CIAR`) ko clean structure me store aur triage karta hai:
- **Deterministic Parser (`parser.py`):** Title/summary se normalized `CIVN-2026-0001` ID, deduplicated `CVE-YYYY-NNNN+` list, severity (`critical`..`unknown`), advisory type, aur affected software nikalta hai. Missing `published_at` ko fake nahi karta (`Not provided`).
- **Offline Sync (`POST /sync-from-items`):** Pehle se ingested M12 `intelligence_items` se idempotently CERT-In advisories banata hai — zero live internet call!
- **Hybrid RLS + SSRF + CSRF:** Shared (`NULL` org) rows sirf `admin` edit/create kar sakta hai; `original_url` par static M09 SSRF guard chalta hai (`resolve_dns=False`); har mutation par CSRF zaroori hai.
- **Test ne ek real bug pakda:** `"civn 2026 12"` normalize nahi ho raha tha kyunki regex `\d{3,6}` tha — fix karke `\d{1,6}` kar diya taaki `CIVN-2026-0012` ban jaye!
