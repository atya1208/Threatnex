# M15 — Intelligence Search Engine (Learning Notes — Hinglish)

## Yeh Module Kya Karta Hai?
`Intelligence Search Engine (M15)` ek unified search bar deta hai jo **bina Elasticsearch, Docker, ya Redis ke** PostgreSQL ke native **GIN Full-Text Search** se dono sources (`intelligence_items` + `certin_advisories`) ko ek saath search karta hai!

## Key Features & Safety
1. **Native PostgreSQL FTS:** `to_tsvector('english', ...)` par GIN indexes (`ix_intelligence_items_fts`, `ix_certin_advisories_fts`) aur `websearch_to_tsquery('english', :q)` + `ts_rank_cd` ranking — ₹0 budget!
2. **100% Parameterized (SQLi-Safe):** Raw user input kabhi SQL string me interpolate nahi hota (`'; DROP TABLE ...` safely plain parameter ki tarah treat hota hai).
3. **Safe Highlighting (Zero XSS):** `SearchView.tsx` matched terms ko React `<mark>` tags me split karke dikhata hai — koi `innerHTML` ya `dangerouslySetInnerHTML` nahi!
4. **Org-Private Saved Searches:** `saved_searches` table par `ENABLE` + `FORCE ROW LEVEL SECURITY` (`organization_id NOT NULL`). `viewer` saved search apply kar sakta hai, par create/delete nahi (`403`).
5. **Live Neon `m02-test` Verified:** `0009 → 0010 → 0009 → 0010` PASS (`EXIT=0`), dono GIN FTS indexes live, aur `websearch_to_tsquery` smoke query verified (`'ransomwar' & 'apach'`, `'civn' <-> '-2026' <-> '-0001' & 'vulner'`).
