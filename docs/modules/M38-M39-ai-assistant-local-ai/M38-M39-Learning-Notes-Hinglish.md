# M38 & M39 — AI Research Assistant & Local AI: Learning Notes (Hinglish)

## 1. M38–M39 kya karte hain?
- **M38 (AI Research Assistant):** Analysts ko 5 bounded CTI draft tasks deta hai (`explain_context`, `summarize_intel`, `extract_iocs`, `draft_attack_mapping`, `draft_report_section`). Har output default `hypothesis` aur `draft_unreviewed` hota hai.
- **M39 (Local AI Integration):** Default `offline_deterministic` engine ₹0 / zero GPU / zero network par chalta hai. Optional `ollama_local` aur `openai_compatible_local` sirf loopback (`localhost`/`127.0.0.1`/`::1`) allow karte hain.

## 2. Security Guards
- **Zero raw API keys:** DB, frontend aur Git mein koi key nahi — sirf uppercase env-var name (`OPENAI_API_KEY`).
- **External Consent Gate:** External HTTPS provider ko data bhejne se pehle `409 EXTERNAL_AI_CONSENT_REQUIRED` aata hai aur explicit analyst consent required hai.
- **Full Disable Independence:** Saare providers disable karne par bhi core THREATNEX modules (IOCs, Feeds, Hunting, Reports) bina kisi issue ke kaam karte hain.
- **Draft-only Report Push:** AI draft sirf `draft` reports mein editable section ke roop mein ja sakta hai (`approved`/`superseded` par `409`).
- **Next Step:** **P6.4 — M40–M41 (STIX 2.1 Support & TAXII Integration -> `20261219_0031`)**.
