# THREATNEX — M24 Learning Notes (Hinglish)

## M24 kya karta hai?
- **M24 (Threat Actor Intelligence)** me hum adversary / threat actor profiles (`APT`, `cybercrime`, `hacktivist`, etc.) store aur search kar sakte hain — aliases, suspected origin, target sectors/regions, aur validated MITRE ATT&CK techniques (`T1566.001`) ke sath.
- **Hybrid Multi-Tenancy:**
  - `organization_id = NULL` → **Shared global profile** (sirf `admin` create/edit/delete kar sakta hai; sab orgs read kar sakti hain).
  - `organization_id = <org_id>` → **Org-private profile** (sirf usi org ko dikhta hai).

## Strict No-Leak Rule (sabse important!)
- Agar koi admin ya analyst ek **shared actor** par apni org ka private **IOC**, private **intel item**, ya private **CERT-In advisory** link karta hai, to backend automatically us evidence row ko **`organization_id = caller_org_id`** par force kar deta hai — chahe request me `is_shared=true` hi kyu na bheja ho!
- Isse ek org ka private IOC kabhi dusri org ko leak nahi hota.

## Attribution Honesty
- Agar kisi actor profile par `0` evidence items attached hain, to UI explicit warning banner dikhata hai (`has_attribution_evidence = false`) taaki analyst unproven attribution ko confirmed fact na samjhe.

## Next Modules
- **M25:** Malware Profiles | **M26:** Campaign Profiles.
