# THREATNEX — M20 Bulk IOC Import Learning Notes (Hinglish)

## M20 Kya Karta Hai?
Jab SOC team ke paas ek saath 50 ya 500 IOCs ki `.txt` ya `.csv` list hoti hai, to har indicator ek-ek karke dalna slow hota hai.
**M20 (Bulk IOC Import)** ek batch me **up to 500 IOCs (`<= 512 KiB`)** validate, preview, aur import karta hai — **bina kisi extra Python package ya Celery/Redis ke!**

## 1. Zero Extra Dependencies — Frontend File Reader
- Browser `File.text()` se local `.txt`/`.csv` file read karta hai, `512 KiB` limit check karta hai, aur plain JSON body ke saath CSRF header bhejta hai.
- Backend me sirf Python stdlib (`csv`, `ipaddress`, `re`) aur existing M19 `validator.py` reuse hota hai.

## 2. Dry-Run Preview (`POST /preview`)
Import chalane se pehle analyst **Validate Preview** click kar sakta hai:
- Zero DB writes!
- Har row ka inferred type (`url`, `email`, `ipv4`, `ipv6`, `sha256`, `sha1`, `md5`, `domain`), `defanged_value`, duplicate status, aur invalid error turant dikhta hai.

## 3. Invalid Row Isolation & Intra-Batch Duplicates
- Agar 100 rows me 3 rows invalid hain (`dropper.exe`), to poora batch fail nahi hota — wo 3 rows `invalid` mark ho jaati hain aur baaki 97 valid rows cleanly import hoti hain (`completed_with_errors`).
- Same batch ke andar agar koi IOC do baar aaye, to in-memory `ioc_map` usse pakad leta hai (`duplicate` in `skip` mode ya `merged` in `merge_sighting` mode) — DB unique constraint crash kabhi nahi hota!
- `merge_sighting` existing IOC ka `source_name` aur `first_seen_at` kabhi overwrite nahi karta.

## 4. Security Controls
- Both `ioc_import_batches` aur `ioc_import_items` pe `ENABLE` + `FORCE ROW LEVEL SECURITY` (`FOR ALL`) laga hai.
- Viewer sirf preview/history/export dekh sakta hai (`Run Bulk Import` hidden & backend `403`).
- Results CSV export me `defanged_value` aur M19 formula-injection guard (`'=` / `'+`) lagta hai.
- UI me koi clickable IOC link nahi hai (strictly `<code>` text) aur zero tokens `localStorage` me.
