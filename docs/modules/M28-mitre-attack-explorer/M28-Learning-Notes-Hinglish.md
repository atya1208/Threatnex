# M28 — MITRE ATT&CK Explorer: Learning Notes (Hinglish)

## 1. M28 kya karta hai?
M28 **THREATNEX** mein ek **MITRE ATT&CK Explorer** add karta hai jisme analysts Enterprise ATT&CK `v20.1` ke tactics, techniques aur sub-techniques browse kar sakte hain aur unhe real evidence ke saath Threat Actors, Malware, Campaigns, Vulnerabilities, IOCs, Intelligence Items, CERT-In Advisories aur Hunt Cases se link kar sakte hain.

- Zero paid APIs, zero external network calls, aur zero naye Python/npm packages.
- Default catalog honest **starter subset** (`15` tactics + `22` curated techniques, jinme 5 v20 AI techniques included hain) hai — UI clearly batata hai ki full coverage ke liye official STIX 2.1 JSON bundle locally import kar sakte ho.

## 2. Database Design (`20261219_0028`)
Teen nayi tables banayi gayi hain, sab pe **Hybrid RLS** (`ENABLE` + `FORCE ROW LEVEL SECURITY`) active hai:
- `mitre_tactics` — shared (`organization_id IS NULL`) ya future org-custom tactics; write sirf `admin`.
- `mitre_techniques` — techniques aur sub-techniques (`parent_technique_id` check ensured); write sirf `admin`.
- `mitre_mappings` — evidence-backed links (8 entity types tak); har mapping mein `source_name`, `evidence_summary`, `confidence` (`0..100`) aur `epistemic_label` zaroori hai.

**Important Postgres rule:** `op.drop_constraint` aur `CheckConstraint` dono mein SQLAlchemy naming convention auto-prefix karta hai (`ck_<table>_`), isliye hamesha short base names use karte hain taaki double-prefixed constraint name (`ck_table_ck_...`) kabhi na bane.

## 3. Security Highlights (Beginner-friendly)
1. **No-Leak Scoping:** Agar koi mapping org-private `ioc`, `hunt_case` ya org-private entity se judi hai, toh backend `is_shared=True` pass hone par bhi use **forcefully org-private** rakhta hai — doosri org ko kabhi data leak nahi hota.
2. **Offline STIX Importer:** `25 MiB` cap ke saath sirf local STIX 2.1 `bundle` JSON accept karta hai. Invalid payload par safe `422` deta hai.
3. **SSRF & Safe DOM:** `source_reference_url` par M09 static SSRF guard (`resolve_dns=False`) lagta hai. Defanged IOCs plain text mein dikhte hain (zero clickable IOC `<a>` tags, zero `innerHTML`).
4. **Honest Heatmap:** Matrix ke columns sirf real database counts se tint hote hain — koi fake demo data nahi.

## 4. Next Step kya hai?
M28 complete hone ke baad **P6.2 — M29 (Threat Correlation Engine)** next step hoga, jo cross-entity links ko correlate karke analyst investigations ko aur fast banayega (owner review ke baad).
