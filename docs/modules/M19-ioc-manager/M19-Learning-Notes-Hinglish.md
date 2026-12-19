# THREATNEX — M19 IOC Manager Learning Notes (Hinglish)

## M19 Kya Karta Hai?
Phase 3 ki shuruat **M19 (IOC Manager)** se hoti hai. Isme org analysts **8 types ke Indicators of Compromise (IOCs)** save, validate, normalize, triage, aur safely export kar sakte hain:
- `ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha1`, `sha256`, `email`

*(Bulk CSV/TXT import M20 me aayega, aur enrichment engines M21–M23 me.)*

## 1. Defanging & Validation Safety
- Analyst raw (`https://evil.example.org`) ya defanged (`hxxps[:]//evil[.]example[.]org`) paste kare — backend safely refang karke exact syntax validate karta hai.
- Invalid IPv4 (`999.1.1.1`), file-extension pseudo-domains (`dropper.exe`, `report.pdf`), `javascript:` URLs, aur galat length hashes turant reject (`422`) hote hain.
- UI me `defanged_value` **sirf plain non-clickable `<code>` text** me dikhta hai — koi accidental click risk nahi! Clickable link sirf optional `source_reference_url` pe hota hai (`rel="noopener noreferrer"` aur SSRF guard ke saath).

## 2. Duplicate Handling: Reject vs Merge Sighting
Unique index `uq_iocs_org_type_normalized` same org me duplicate IOC banne se rokta hai:
- **`reject` (default):** `409 Conflict` return karta hai existing `ioc_id` ke saath.
- **`merge_sighting`:** `sighting_count` increment karta hai, `last_seen_at` update karta hai, aur tags merge karta hai — **lekin original `source_name` aur `first_seen_at` kabhi overwrite nahi karta!**

## 3. Immutable Indicators & Formula-Safe CSV Export
- `PATCH /api/v1/iocs/{id}` pe `extra="forbid"` laga hai — `ioc_type`, `raw_value`, `normalized_value`, `defanged_value` kabhi change nahi ho sakte (`422`).
- `GET /api/v1/iocs/export` sirf **`defanged_value`** export karta hai aur spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) ko leading `'` prefix se neutralize karta hai.

## 4. Security & Multi-Tenancy
- `iocs` **strictly org-private** hai: `ENABLE` + `FORCE ROW LEVEL SECURITY` + `iocs_tenant_isolation` (`FOR ALL`).
- Viewer sirf read / Copy Defanged / Export kar sakta hai (Add/Edit/Delete hidden & backend `403`).
- Saare mutations CSRF-protected aur audited hain (`ioc.created`, `ioc.sighting_merged`, `ioc.updated`, `ioc.deleted`).
