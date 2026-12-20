# P3 — Threat Hunting Room (Hinglish Learning Notes)

## Yeh Kya Hai?
P3 ne THREATNEX me **dedicated 4-panel Threat Hunting Room** (`#/hunting-room`) add kiya hai — jahan analyst apne investigation ko graph, timeline, evidence, aur detection artifacts ke saath ek jagah chala sakta hai. Zero extra libraries install ki gayi hain (pure React SVG graph, Cytoscape/Neo4j ki zaroorat nahi).

## 4 Panels Ka Kaam
1. **Left Rail (Hunt Cases):** Active/closed cases search & filter karo, naya hunt case kholo (entity views se `Open in Hunting Room` dabane par seed ID auto-fill hota hai!), aur admin users non-destructive **Retention Dry-Run** chala sakte hain.
2. **Center Canvas (`HuntGraphCanvas`):** Native interactive SVG relationship graph — zoom, pan, reset, node click, aur edge-type filters. **Solid line** = source-backed link; **Dashed amber line (`is_hypothesis`)** = analyst ka hypothesis. 60 nodes par progressive truncation warning aata hai taaki browser slow na ho.
3. **Right Node Inspector:** Selected node ka provenance, defanged IOC (strictly non-clickable!), **Run Local Pivot** (offline M12–M27 DB records check karta hai — agar data missing ho toh `pivot_unavailable` bolta hai, kabhi benign assume nahi karta!), aur **Add Manual Pivot (Offline)**.
4. **Bottom Drawer:** 4 tabs — `TIMELINE`, `EVIDENCE`, `ARTIFACTS` (YARA/Sigma/Snort notes), aur `REPLAY` (deterministic step-by-step scrubber jo sirf DB me saved `hunt_timeline_events` se chalta hai).

## Report Studio & Retention Safety
- Header ke **Create Report from Hunt** button se seedha M36 Report Studio (`#/reports?context=hunt_case&id=...`) khulta hai, jisme nodes defanged aur hypotheses clearly marked aate hain.
- **Retention Policies** default `transient_noise = 48h` rakhti hain, par dry-run `deleted_count = 0` return karta hai aur **preserved / report-linked** records ko hamesha skip karta hai.
- **Security:** `ENABLE` + `FORCE ROW LEVEL SECURITY` saare 6 naye tables pe verified hai (Neon `m02-test` PG 18.7, `TABLE_COUNT: 43`). Koi auth token ya hunt data `localStorage` me store nahi hota.
