# M46 Addendum — YARA & Sigma Validation and Rule Export (`GAP-05`, Hinglish Notes)

## M46 kya karta hai?
**M46 — Detection Engineering Workbench** CTI analysts ko **YARA, Sigma, Snort, Suricata aur KQL** rules store, review, validate aur export karne deta hai.

## YARA aur Sigma basics (Simple Hinglish)
- **YARA:** Malware files ya memory patterns pehchanne ka rule language (`rule name { meta: ... strings: ... condition: ... }`).
- **Sigma:** SIEM logs (Windows/Linux/Cloud) mein suspicious activity dhoondhne ka YAML-based standard format (`title`, `logsource`, `detection`, `condition`).

## Sprint 04 mein kya improve hua (`GAP-05` closure)
1. **Structured Offline Static Validator (`backend/app/modules/detections/validator.py`):**
   - Pehle sirf basic substring checks the.
   - Ab **3 clear statuses** milte hain: **`valid`**, **`valid_with_warnings`**, aur **`invalid`**.
   - Har diagnostic mein `severity` (`error`/`warning`), `code`, `message`, `suggestion`, aur `line`/`column` number aata hai.
   - **YARA checks:** empty/oversized (`32,000` chars), `rule <identifier>` declaration, comments/strings ko ignore karke balanced `{}` / `()`, unclosed quotes/comments, required `condition:` (non-empty), aur recommended `meta:`/`strings:` warnings.
   - **Sigma checks:** empty/oversized, tab-indentation error, malformed YAML mapping lines, duplicate top-level keys, unclosed quotes, required `title:` / `logsource:` / `detection:` / `condition:`, aur recommended `id:` / `level:` warnings.
2. **Parser Limitation (Honest Disclosure):**
   - Locked backend environment mein `yara`, `sigma`, aur `PyYAML` installed nahi hain (`UV_YAML: NOT_IN_LOCKED_VENV`).
   - Isliye yeh **conservative pure-Python offline static structural validation** hai — full YARA compiler ya full Sigma YAML specification compliance ka claim nahi karta.
   - Rules **kabhi execute ya compile** nahi hote.
3. **Dry-Run Validation API & Format-Aware Secure Export (`router.py`):**
   - Naya endpoint: **`POST /api/v1/detections/validate`** (`INTEL_READ` + CSRF).
   - Existing **`GET /api/v1/detections/{rule_id}/export?ext=...`** extend kiya gaya (no duplicate endpoint):
     - YARA: `.yar`, `.yara`
     - Sigma: `.yml`, `.yaml`
     - Mismatched extension → `422`.
     - `sanitize_export_filename()` path traversal (`..`, `/`, `\`) block karta hai.
     - Headers: `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`.
     - Audit event `detection.exported` record hota hai (**raw rule content logs mein kabhi nahi jaata**).
4. **Frontend Workflow (`DetectionsView.tsx`):**
   - Create form mein **"Validate Draft"** button jo exact line/column diagnostics dikhata hai save karne se pehle.
   - Selected rule card par validation badge aur structured diagnostics list.
   - Format-aware export links (**`Export .yar`**, **`Export .yara`**, **`Export .yml`**, **`Export .yaml`**).

## Example Rules
```yara
rule demo_loader {
  meta:
    author = "threatnex-analyst"
    description = "Detects suspicious loader marker"
  strings:
    $s1 = "MZ-THREATNEX"
  condition:
    $s1
}
```
```yaml
title: Suspicious Encoded PowerShell
id: 11111111-1111-1111-1111-111111111111
level: high
logsource:
  product: windows
detection:
  selection:
    CommandLine|contains: '-enc'
  condition: selection
```
