# M40 & M41 — STIX 2.1 & TAXII 2.1: Learning Notes (Hinglish)

## 1. M40 & M41 kya karte hain?
- **M40 (STIX 2.1 Import/Export):** THREATNEX ke IOCs, Threat Actors, Malware, Campaigns, Vulnerabilities, Correlations aur Reports ko standard **STIX 2.1 JSON bundle** mein export aur wapas idempotently import karta hai.
- **M41 (TAXII 2.1 Integration):** HTTPS TAXII 2.1 collections se `Accept: application/taxii+json;version=2.1` ke saath bounded polling karta hai aur fetched bundle ko `stix_codec.import_stix_bundle` mein feed karta hai.

## 2. Security Highlights
- Zero raw API keys/tokens in DB, UI, ya Git — sirf uppercase env-var reference (`TAXII_API_TOKEN`).
- `follow_redirects=False`, HTTPS-only, M09 SSRF guard, aur `2 MiB` response cap.
- `stix_exchange_runs` aur `taxii_connections` dono par strict org-private `FORCE RLS`.
- **Next Step:** `M42–M43` (owner review ke baad).
