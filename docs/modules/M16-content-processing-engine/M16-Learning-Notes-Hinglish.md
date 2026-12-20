# THREATNEX — M16 Content Processing Engine Learning Notes (Hinglish)

## M16 Kya Karta Hai?
Jab M12 (Feed Engine) aur M14 (Global Feed) internet se raw threat intel items laate hain, to unka text kabhi-kabhi dirty hota hai: weird Unicode characters, leftover HTML tags, extra spaces, ya defanged indicators jaise `hxxps://evil[.]example[.]org`.

**M16 (Content Processing Engine)** is raw data ko **offline aur deterministic** tarike se clean karta hai aur useful metadata nikalta hai — bina original source record ko badle aur bina kisi paid AI API ke.

## 1. Provenance Immutable Kyun Rakhte Hain?
Socho aap ek CTI analyst ho aur report me evidence cite karna hai.
- Original columns (`title`, `summary`, `canonical_url`, `source_name_snapshot`, `published_at`, `collected_at`, `content_hash`) ko hum **bilkul touch nahi karte**.
- Cleaned data aur extracted indicators **naye derived columns** (`normalized_title`, `cleaned_text`, `normalized_fingerprint`, `extracted_iocs`, `mitre_techniques`, `word_count`) me save hote hain.
- Har item ka `epistemic_label` abhi bhi `'source_claim'` hi rehta hai — matlab system fake certainty nahi banata.

## 2. Defanging / Refanging Safety
- Backend memory me `hxxps://bad[.]example[.]org` ya `198[.]51[.]100[.]12` ko temporarily refang karke extract karta hai.
- Invalid IPv4 (`999.1.1.1`) aur false-positive filenames (`dropper.exe`, `report.pdf`) ko reject kar deta hai.
- Frontend (`ProcessingView.tsx`) pe saare extracted IOCs ko **wapas defang karke plain text badges** me dikhata hai — **koi clickable link nahi!** Taaki koi analyst galti se malicious URL pe click na kar de.

## 3. `normalized_fingerprint` (M17 Ki Taiyari)
Har cleaned item ka lowercase `normalized_title + "\n" + cleaned_text` leke uska SHA-256 hash (`normalized_fingerprint`) banaya jaata hai.
Next module **M17 (Deduplication & Correlation)** is fingerprint ko use karke duplicate aur related reports ko pakdega!

## 4. Security Guards
- **Zero `innerHTML`** aur zero `localStorage` auth tokens.
- **CSRF protection** saare POST routes (`/preview`, `/run`, `/items/{id}`) pe enforced hai.
- **RBAC:** `viewer` sirf read & dry-run preview kar sakta hai; batch buttons UI me hide hain aur backend `403` deta hai. `analyst` shared items ko reprocess nahi kar sakta (`admin` only).
- **RLS:** `content_processing_runs` table pe `ENABLE` + `FORCE ROW LEVEL SECURITY` lagaya hai (4 hybrid policies).
- **Short constraint names:** SQLAlchemy `NAMING_CONVENTION` auto-prefix `ck_<table>_` lagata hai, isliye migration me short names pass kiye taaki double-prefix na ho (offline SQL se pehle verify kiya).

## 5. Honest Open Notes
- `NOBYPASSRLS` runtime role test abhi bhi Neon `neondb_owner` privilege ki wajah se `BLOCKED` hai.
- Live `pg_dump`/`pg_restore` `NOT RUN` hai (local PG client absent).
- Dev-only npm audit findings `DEP-001`–`DEP-003` open hain (`--force` nahi chalaya).
