# M12 — Threat Intelligence Feed Engine (Learning Notes — Hinglish)

## Yeh Module Kya Karta Hai?
`Feed Engine (M12)` registered sources (M11) se real RSS 2.0, Atom 1.0, CISA KEV JSON, aur JSON Feed items safely fetch aur store karta hai — bina Docker, Redis, Celery, ya Kafka ke!

## Safety First — Kaise Protect Kiya Gaya Hai?
1. **Manual Redirect SSRF Guard:** `httpx` me `follow_redirects=False` rakha gaya hai. Shuruati URL aur har redirect `Location` (max `3` hops) par M09 ka `validate_outbound_url(..., resolve_dns=True)` chalta hai — agar koi site `169.254.169.254` par redirect kare to turant **`ssrf_blocked`**.
2. **Timeout & Size Cap:** Strict `10s` timeout aur `2 MiB` streaming byte limit, taaki slow ya huge feed server ko hang na kare.
3. **XXE / Billion-Laughs Protection:** XML parse karne se pehle `<!DOCTYPE` aur `<!ENTITY` reject kiye jate hain.
4. **Plain Text + Safe Links:** HTML tags stdlib `html.parser` se hataye jate hain (`<script>`/`<style>` skip), aur UI me sirf `http:`/`https:` links `rel="noopener noreferrer"` ke saath render hote hain.
5. **Provenance & Idempotency:** Har item par `source_name_snapshot`, `canonical_url`, `content_hash` (SHA-256), `collected_at`, aur `epistemic_label='source_claim'` save hota hai. Missing `published_at` ko fake nahi kiya jata (`null` hi rehta hai). Dobara fetch karne par duplicate `(source_id, canonical_url)` skip ho jate hain.

## Live Neon `m02-test` Verification
- Migration `0006 → 0007 → 0006 → 0007` cleanly PASS hui (`EXIT=0`).
- `intelligence_items` aur `feed_fetch_runs` dono par `ENABLE` + `FORCE ROW LEVEL SECURITY`, `8` policies, `10` check constraints, aur `9` indexes verified hain.
