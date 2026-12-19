# M14 — Global Intelligence Feed (Learning Notes — Hinglish)

## Yeh Module Kya Karta Hai?
`Global Intelligence Feed (M14)` international CTI feeds (CISA, NVD, BleepingComputer, The Hacker News, Security Affairs) ko alag duplicate table banaye bina **`intelligence_items`** par hi organize aur filter karta hai!

## Key Features
1. **Deterministic Classifier (`classifier.py`):** Offline rules se `threat_type` (`ransomware`, `apt`, `vulnerability`, `phishing`, `malware`, `supply_chain`, `advisory`, `general`), `severity_hint`, aur uppercase deduplicated `cve_ids` nikalta hai. Missing `published_at` ko kabhi fake nahi karta; `epistemic_label='source_claim'` hi rehta hai.
2. **M12 Auto-Tagging Hook:** Jab bhi M12 koi naya item ingest karta hai, wo automatically `source.region`, `source.category`, aur classifier tags save karta hai.
3. **Freshness & Staleness Strip:** Har international source honestly dikhta hai: `Healthy`, `Stale` (enabled aur `last_fetched_at > 2 * poll_interval_minutes`), `Failing`, `Rate Limited`, ya `Never Fetched`.
4. **Offline SQL ne ek bug bachaya:** `op.create_check_constraint` aur `op.drop_constraint` me full `ck_intelligence_items_*` naam dene se double prefix ban raha tha — Neon par chalane se pehle hi short base names (`region_not_blank`, etc.) fix kar diye!
5. **Live Neon `m02-test` Check:** `0008 → 0009 → 0008 → 0009` cleanly PASS hui (`EXIT=0`), `6` naye columns, `10` check constraints, `11` indexes, aur intact `ENABLE`+`FORCE RLS` verified.
