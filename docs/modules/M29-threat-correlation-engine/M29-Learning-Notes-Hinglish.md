# M29 — Threat Correlation Engine: Learning Notes (Hinglish)

## 1. M29 kya karta hai?
M29 **THREATNEX** ka **final Phase 3 module** hai. Yeh alag-alag modules ke data — IOCs, Threat Actors, Malware, Campaigns, Vulnerabilities (CVEs), CERT-In Advisories, Intel Items, aur MITRE ATT&CK Techniques — ko ek hi **cross-entity correlation ledger aur SVG neighborhood graph** mein jodta hai.

- M17 `intelligence_correlations` untouched hai (woh document-to-document dedup ke liye hai).
- Zero Neo4j, zero Cytoscape, zero paid APIs, aur zero naye packages — graph pure **React SVG** mein bana hai.

## 2. Do tarah ki Correlations (Direct vs Derived)
1. **Direct Evidence (`0.85–0.95`):** Jo explicit links already M24–M28 tables mein stored hain, unhe source provenance ke saath mirror karta hai.
2. **Derived Overlaps (`hypothesis`):** Agar do entities same IOC, CVE, CERT-In advisory, ya `>= 2` ATT&CK techniques share karti hain, toh engine ek **hypothesis** link banata hai aur clearly notice dikhata hai ki *overlap attribution prove nahi karta*.

## 3. Security & Correctness Rules
- **Canonical Ordering:** Hamesha `left_entity_key < right_entity_key` store hota hai taaki `(A, B)` aur `(B, A)` duplicate ya self-link `(A, A)` kabhi na bane.
- **No-Leak IOC Check:** Database constraint `ioc_never_shared` aur backend dono guarantee karte hain ki koi bhi IOC link kabhi shared (`organization_id IS NULL`) na ban sake.
- **Cross-Org Isolation:** `org_A` aur `org_B` ki entities kabhi link nahi hotin.
- **Idempotent Re-run:** Dobara correlation chalane par analyst ka `confirmed` ya `dismissed` decision overwrite nahi hota.
- **Escalate to Hunt:** Ek click mein correlation seedha Hunting Room (`#/hunting-room`) ke real `hunt_cases`, `hunt_nodes` (MITRE technique -> `custom_artifact`), aur `hunt_edges` mein convert ho jati hai.

## 4. Next Step kya hai?
M29 ke saath **saare Phase 3 modules (M19–M29)** complete ho gaye! Next step **P6.3 — M38–M39 (Optional AI Research Assistant & Local AI)** hoga (owner review ke baad).
