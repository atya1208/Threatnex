# THREATNEX — M17 Deduplication & Correlation Learning Notes (Hinglish)

## M17 Kya Karta Hai?
Alag-alag threat intel feeds aksar same incident ya malware campaign pe alag reports publish karte hain.
**M17 (Deduplication & Correlation)** automatically dhoondhta hai ki kaunse do items:
1. **`exact_duplicate` (`100%`)** hain — same `normalized_fingerprint` ya `content_hash`
2. **`near_duplicate` (`>= 65%`)** hain — stopword hatane ke baad title+text tokens ka Jaccard overlap
3. **`shared_ioc`** — same IPv4, domain, URL, hash, ya email
4. **`shared_cve`** — same `CVE-YYYY-NNNN+`
5. **`shared_mitre`** — 2+ shared ATT&CK techniques, ya 1 technique + similar title (`>= 25%`)

## 1. Source Items Kabhi Delete Nahi Hote
M17 kisi bhi original `intelligence_items` row ko delete ya overwrite nahi karta. Hum ek separate `intelligence_correlations` table me link save karte hain aur `match_reasons` JSON me exact proof likhte hain (kyun match hua).

## 2. Canonical Ordering & Multi-Tenancy Safety
- Har pair me `left_item_id < right_item_id` enforced hai (DB check constraint `ck_intelligence_correlations_left_lt_right`). Isse self-link aur reversed duplicate pairs (`A,B` vs `B,A`) impossible ho jaate hain.
- **Cross-org isolation:** Do alag organizations ke private items kabhi link nahi hote. `organization_id` tabhi `NULL` hota hai jab **dono** items shared global intel hon.
- Dono tables (`intelligence_correlations`, `correlation_runs`) pe `ENABLE` + `FORCE ROW LEVEL SECURITY` aur 4 hybrid policies hain.

## 3. Epistemic Honesty & Analyst Review
- Auto-detected link ka `epistemic_label` hamesha `'hypothesis'` hota hai.
- Jab analyst **Confirm** karta hai, tabhi wo `'analyst_assessment'` me upgrade hota hai.
- Re-run karne par analyst ka `confirmed`/`dismissed` decision preserve rehta hai — system usko overwrite nahi karta!

## 4. Bucketed Indexing (Laptop-Friendly)
Har item ko sabhi items se compare karne (`O(n^2)`) ke bajaye, `detector.py` fingerprint, hash, CVE, IOC, MITRE, aur title tokens ke **buckets (inverted index)** banata hai — taaki free-tier/laptop setup pe bhi fast chale bina Elasticsearch ya Neo4j ke.

## 5. Security Controls
- Shared IOCs UI me **defanged plain-text badges** hain — **koi clickable link nahi**.
- Viewer sirf read kar sakta hai (Run/Confirm/Dismiss buttons hidden & backend `403`).
- Analyst sirf `org` scope run kar sakta hai (`all` scope `admin`-only `403`).
- Saare mutations CSRF-protected aur audited hain (`correlation.run_completed`, `correlation.reviewed`).
