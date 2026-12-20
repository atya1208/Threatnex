# M46 — Detection Engineering Workbench: Learning Notes (Hinglish)

## 1. M46 kya karta hai?
- Analysts ke liye ek org-private **Detection Rule Library** deta hai jisme **YARA, Sigma, Snort, Suricata, aur KQL** rules store, review, filter, copy, aur download kar sakte hain.
- Har rule plain text mein store hota hai aur static sanity check (`validator.py`) non-blocking warnings deta hai — **koi bhi rule execute nahi hota**.

## 2. Security Highlights
- Strict org-private `FORCE RLS` + cross-org `404`.
- Duplicate `rule_code` par `409 Conflict`.
- Plain-text download par `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`.
- Admin-only delete (`AUDIT_READ`), viewer read-only UI.
- **Next Step:** `M47 — CLI Scheduler & ₹0 Deployment Runbook`.
