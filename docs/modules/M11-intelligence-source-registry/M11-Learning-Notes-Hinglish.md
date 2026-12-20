# M11 — Intelligence Source Registry (Learning Notes — Hinglish)

## Yeh Module Kya Karta Hai?
`Intelligence Source Registry (M11)` Phase 2 ka pehla module hai. Yahan hum free, public CTI sources (jaise **CERT-In**, **CISA**, **NVD**, **BleepingComputer**, **The Hacker News**, **Security Affairs**) aur apni org ke private feeds ko safely register karte hain.
- **Imandari (Honesty):** M11 me koi live HTTP ya DNS fetch nahi hota — isliye har source abhi **`Never fetched`** dikhta hai. Asli fetching **M12** me aayegi.
- **Admiralty Tier (`A`–`F`):** Har source ko reliability grade milta hai (jaise official CERT-In/CISA = `Tier A`, news = `Tier B`, unknown = `Tier F`).

## Hybrid Multi-Tenancy & Security
1. **Shared vs Org-Private Sources:** `organization_id IS NULL` wale sources sab orgs dekh sakti hain (`SELECT`), lekin edit/create/delete sirf **`admin`** kar sakta hai. Org-private sources `analyst` aur `admin` manage karte hain.
2. **Partial Unique Indexes:** PostgreSQL me `NULL != NULL` hota hai, isliye humne do partial unique indexes banaye (`uq_intelligence_sources_shared_url` aur `uq_intelligence_sources_org_url`) taaki duplicate URLs dono scopes me block ho sakein.
3. **SSRF Guard (Zero Network Call):** `validate_outbound_url(..., resolve_dns=False)` se `127.0.0.1`, `169.254.169.254`, `file://`, `localhost`, `.local`, aur embedded credentials turant `422` se reject ho jate hain.
4. **Live Neon `m02-test` Check:** Migration `0005 → 0006 → 0005 → 0006` cleanly PASS hui, aur `ENABLE`+`FORCE RLS`, `4` policies, `7` check constraints, aur `6` indexes verify hue.
