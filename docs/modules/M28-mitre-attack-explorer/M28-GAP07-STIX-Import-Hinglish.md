# M28 Addendum — Offline MITRE ATT&CK STIX 2.1 Import (`GAP-07`, Hinglish Notes)

## Simple Concept
**MITRE ATT&CK** ek global cyber-attack knowledge base hai jisme attackers ke steps (**Tactics** jaise Execution `TA0002`), methods (**Techniques** jaise `T1059`), aur specific variants (**Sub-techniques** jaise `T1059.001` PowerShell) STIX 2.1 JSON format mein aate hain.

THREATNEX mein starter catalog (`15` tactics, `22` techniques) pehle se tha. Sprint 05 ne existing offline STIX importer (`backend/app/modules/mitre/stix_importer.py`) ko **production-safe, version-aware aur fully transparent** banaya hai — bina kisi external API download ya DB migration ke (`20261219_0033`, `58` tables intact).

## Sprint 05 mein kya upgrade hua?
1. **`spec_version == "2.1"` check:** Galat STIX version (`2.0`, etc.) immediately HTTP `422` se reject hota hai.
2. **Duplicate ID deduplication:** Same STIX `id` bundle mein repeat ho toh `duplicate_objects` mein count hota hai aur double-import nahi hota.
3. **Version guard (No stale overwrite):** Agar DB mein `v20.1` technique pehle se hai aur koi older `v14.0` bundle import kare, toh newer record overwrite **nahi** hota (`older_version_skipped`).
4. **Supported vs Unsupported reporting (Never silent drop):**
   - `SUPPORTED_STIX_TYPES` (`10` types): `x-mitre-tactic`, `attack-pattern`, `intrusion-set`, `malware`, `tool`, `course-of-action`, `relationship`, `identity`, `marking-definition`, `x-mitre-matrix`.
   - Unknown types `unsupported_object_counts` mein transparently report hote hain.
5. **Relationship validation:** `source_ref` / `target_ref` check karke `relationships_valid`, `relationships_missing_target`, aur `duplicate_relationships` count hota hai.
6. **Detection Guidance extraction:** `x_mitre_detection` aur `x_mitre_data_sources` ab automatically `MitreTechnique.detection_guidance` column mein save hote hain.
7. **Dry-Run Mode + UI Summary (`MitreExplorerView.tsx`):**
   - Admin **"Dry-run only"** tick karke bina DB write kiye poora validation report dekh sakta hai.

## Honest Limitation
- Official MITRE ATT&CK Enterprise JSON bundle (`~35–45 MiB` uncompressed; repo limit `25 MiB`) repo mein bundled nahi hai; tests synthetic STIX 2.1 fixtures use karte hain.
- Full relationship table persistence (`intrusion-set`/`malware`/`tool` STIX objects ke liye alag tables) create nahi ki gayi — unhe `supported_object_counts` aur relationship validation checks mein track kiya jaata hai taaki existing `M24–M26` aur `M28` schema duplicate na ho.
