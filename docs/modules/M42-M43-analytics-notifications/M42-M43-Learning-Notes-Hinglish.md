# M42 & M43 — Advanced Analytics & Notification Engine: Learning Notes (Hinglish)

## 1. M42 & M43 kya karte hain?
- **M42 (Advanced Analytics):** Real org-scoped trends, Admiralty A–F source reliability, top ATT&CK techniques, aur report/hunt/AI breakdowns pure **React SVG charts** mein dikhata hai (`7d`/`30d`/`90d`) + safe CSV export.
- **M43 (Notification Engine):** Live CTI alerts (`critical_certin`, `kev_vuln`, `high_risk_ioc`, `failing_source`, `ai_draft_pending`, `stix_poll_error`, `correlation_confirmed`) ko idempotently in-app notifications aur optional HMAC-SHA256 signed webhooks mein deliver karta hai.

## 2. Security Highlights
- Formula-injection-safe CSV (`neutralize_csv_cell`).
- Webhook URL par HTTPS-only + M09 SSRF guard + env-var-only HMAC secret (`X-THREATNEX-Signature`).
- Dono tables par strict org-private `FORCE RLS`.
- **Next Step:** `M44–M45` (Security Hardening & PWA Release).
