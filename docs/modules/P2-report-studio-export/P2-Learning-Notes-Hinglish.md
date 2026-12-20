# P2 — Threat Report Studio & Export Engine (Hinglish Notes)

## P2 (M36 + M37) Kya Karta Hai?
- Ab analyst **16 CTI templates** se report bana sakte hain — blank ya directly kisi **IOC, Threat Actor, Malware, Campaign, CVE, CERT-In Advisory, ya Intel Item** se auto-populated!
- **No Fake Facts Rule:** Agar source mein CVSS score, date, enrichment, ya risk nahi hai toh report mein seedha **`Not Established / Not Available`** likha jata hai.
- **Immutability & Non-Destructive Fork:** `draft -> reviewed -> approved` hone ke baad report lock ho jati hai (`PATCH` pe `409 Conflict`). Change chahiye toh **Fork New Version** dabao — `v2` draft banega, `v1` approved & SHA-256 snapshot safe rahenge!
- **DOCX, PDF & HTML Exports:**
  - **DOCX (`python-docx`):** bilkul unlocked & editable, A4 layout, **left-aligned `Page X of Y` footer** (OOXML `PAGE`/`NUMPAGES` fields), embedded linear process-flow PNG & bar chart, defanged IOC annexure, Evidence Appendix (`E-01...`).
  - **PDF (`reportlab`):** pure Python, valid `%PDF-`, left-aligned `Page X of Y` footer, wrapped tables.
  - **HTML:** `html.escape` har jagah (zero `<script>` XSS) + strict CSP header.
- **Viewer Safety:** Viewer draft export nahi kar sakta (`403`), sirf **`approved`** report export kar sakta hai.
- **Cross-Module Flow:** 6 entity views (`IOC`, `Actor`, `Malware`, `Campaign`, `CVE`, `CERT-In`) pe compact **"Draft Report"** button add hua jo `#/reports?context=...&id=...` kholta hai.

## Next Step
P2 complete & live Neon pe verified (`20261219_0024 (head)`, `TABLE_COUNT: 37`). Agla planned step owner approval ke baad **P3 — Threat Hunting Room (M30–M35, migration `0025`)** hai.
