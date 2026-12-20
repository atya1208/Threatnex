# M44 & M45 — Security Hardening & PWA Release: Learning Notes (Hinglish)

## 1. M44 — Security Hardening
- `Referrer-Policy` ko `no-referrer` kiya gaya hai taaki sensitive internal URLs kisi external site par leak na hon.
- Programmatic test saare `/api/v1/*` routes ko check karta hai ki un par auth aur CSRF guards active hain.
- `mitre_mappings` mein duplicate entry par ab `409 Conflict` milta hai.
- `npm audit --omit=dev`: **0 production vulnerabilities**.

## 2. M45 — Safe PWA App Shell
- `manifest.webmanifest` aur static SVG icon se THREATNEX installable desktop/mobile PWA ban gaya hai.
- **Most important rule in `sw.js`:** `/api/` calls aur non-GET requests hamesha **network-only** hain — koi bhi threat intelligence data Service Worker cache mein store nahi hota.
