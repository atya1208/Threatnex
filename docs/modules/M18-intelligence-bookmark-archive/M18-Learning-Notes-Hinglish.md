# THREATNEX — M18 Intelligence Bookmark & Archive Learning Notes (Hinglish)

## M18 Kya Karta Hai?
Jab analyst `Search`, `Global Feed`, ya `CERT-In Center` me koi important report dekhta hai, to ek click me usko **org-private Bookmark** bana sakta hai — aur baad me usse **folder**, **tags**, **TLP classification**, **priority**, **annotation**, aur **archive** ke saath organize kar sakta hai.

## 1. Snapshot Kyun Save Karte Hain? (`ON DELETE SET NULL`)
Agar upstream feed item ya CERT-In advisory baad me cleanup/delete ho jaaye, to analyst ka saved evidence gayab nahi hona chahiye!
- Isliye `intel_item_id` aur `certin_advisory_id` FKs `ON DELETE SET NULL` hain.
- Bookmark ke andar `title_snapshot`, `source_name_snapshot`, `original_url_snapshot`, `published_at_snapshot`, aur `collected_at_snapshot` **immutable** save rehte hain.
- `PATCH` API me `extra="forbid"` laga hai — koi user `title_snapshot` ya `original_url_snapshot` ko spoof nahi kar sakta (`422`).
- Agar original row hat jaaye, UI honestly dikhata hai: **`source removed (snapshot kept)`**.

## 2. Duplicate Bookmarks Block (`409 Conflict`)
Do partial unique indexes (`uq_intel_bookmarks_org_item` aur `uq_intel_bookmarks_org_certin`) guarantee karte hain ki ek organization same item ko do baar bookmark na kar paaye.
Backend `409 Conflict` return karta hai, aur `QuickBookmarkButton` button state ko cleanly **`Already bookmarked`** pe lock kar deta hai.

## 3. TLP Classification & Epistemic Label
- Default `classification`: `tlp_green` (`tlp_clear`, `tlp_green`, `tlp_amber`, `tlp_amber_strict`, `tlp_red`, `unclassified`).
- Default `epistemic_label`: `analyst_assessment` (kyunki analyst ne deliberately curate/bookmark kiya hai).
- Archive karne pe `is_archived=true` aur `archived_at` UTC timestamp set hota hai; Restore karne pe clear ho jaata hai.

## 4. Security & Multi-Tenancy
- `intelligence_bookmarks` **strictly org-private** hai — `ENABLE` + `FORCE ROW LEVEL SECURITY` aur fail-closed policy `intelligence_bookmarks_tenant_isolation` (`FOR ALL`).
- Viewer sirf read kar sakta hai — Edit / Archive / Delete aur `QuickBookmarkButton` hidden hain aur backend `403` deta hai.
- Saare mutations CSRF-protected aur audited hain (`bookmark.created`, `bookmark.updated`, `bookmark.archived`, `bookmark.restored`, `bookmark.deleted`).

## Phase 2 Complete (M11–M18)!
- **M11:** Intelligence Source Registry
- **M12:** Threat Intelligence Feed Engine
- **M13:** CERT-In Advisory Center
- **M14:** Global Intelligence Feed
- **M15:** Intelligence Search Engine
- **M16:** Content Processing Engine
- **M17:** Deduplication & Correlation
- **M18:** Intelligence Bookmark & Archive
