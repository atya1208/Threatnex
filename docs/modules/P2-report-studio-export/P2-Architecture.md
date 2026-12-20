# P2 — Threat Report Studio & Export Engine (M36 + M37): Architecture

- **Branch:** `feat/p2-report-studio-export` (stacked on `feat/p1-visual-foundation-snow` @ `2e35439`)
- **Migration:** `20261219_0024_report_studio.py` (`down_revision: 20261219_0023`, `TABLE_COUNT: 33 → 37`)
- **Approved New Backend Dependencies:** `python-docx==1.2.0`, `reportlab==5.1.3` (transitive: `pillow==13.0.0`, `lxml==6.2.1`, `charset-normalizer==3.5.3`). **Zero** npm additions, **zero** headless browsers/Redis/Celery/Docker/paid APIs.

## 1. Strictly Org-Private Schema (`ENABLE` + `FORCE RLS`)
1. `threat_reports` (`10` `ck_*` checks, `uq_threat_reports_org_num_ver`, `3` `ix_*`): metadata, TLP, workflow (`draft`/`reviewed`/`approved`/`superseded`), non-destructive `parent_report_id` revisioning, editable JSONB `sections`, `detection_artifacts`, `visuals_config`, retention hooks (`is_preserved`, `retention_hold_reason`), and `hunt_case` context compatibility for P3.
2. `report_evidence_links` (`7` `ck_*` checks incl. `ON DELETE SET NULL`-safe `target_fk_consistency`, `uq_report_evidence_citation`): immutable provenance snapshots (`E-01...`), defanged indicator snapshot, never-fabricated `observed_at_snapshot`.
3. `report_versions` (`3` `ck_*` checks incl. SHA-256 hex regex, `uq_report_versions_report_ver`): immutable JSONB snapshot ledger recorded on workflow transitions and forks.
4. `report_export_jobs` (`7` `ck_*` checks, `ix_report_export_jobs_report_exported`): export audit ledger with format, visual style, byte size, and SHA-256 checksum.

## 2. Backend Module (`backend/app/modules/reports/`)
- `templates.py`: Declarative registry of **all 16 templates** (`apt_assessment`, `malware_analysis`, `ransomware_intelligence`, `phishing_fraud_campaign`, `vulnerability_exploitation`, `ioc_infrastructure`, `threat_actor_profile`, `cyber_threat_landscape`, `incident_analysis`, `threat_campaign_correlation`, `security_advisory_certin`, `threat_hunting_detection`, `daily_weekly_brief`, `data_breach_assessment`, `identity_threat_assessment`, `cloud_threat_assessment`).
- `autopopulate.py`: Grounded read-only assembler from M12–M27 (`iocs` + M22/M23, `threat_actors`, `malware_families`, `campaigns`, `vulnerabilities`, `certin_advisories`, `intelligence_items`). Missing fields render verbatim as `Not Established / Not Available`; indicators strictly defanged.
- `visuals.py`: Deterministic, evidence-derived linear process-flow & source coverage PNG renderers (`PIL.ImageDraw`, B&W print default & restrained teal `color_ops` mode) + escaped inline SVG + structured JSON specs for safe React JSX rendering.
- `exporters.py`:
  - **DOCX (`python-docx`, unlocked & editable):** A4 margins, cover metadata block, running header, **left-aligned `PAGE` / `NUMPAGES` OOXML footer (`Page X of Y`)**, zero `documentProtection`, embedded PNG diagrams, plain-text YARA/Sigma/Snort blocks, defanged IOC annexure, Evidence Appendix (`E-01...`).
  - **PDF (`reportlab`):** A4, custom `_LeftNumberedCanvas` with **left-aligned `Page X of Y`**, wrapped tables, epistemic tags, Evidence Appendix, verified `%PDF-` magic bytes.
  - **HTML:** self-contained, `html.escape` everywhere, print-friendly A4 CSS, inline escaped SVG, download CSP header (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`).
- `router.py` (`/api/v1/reports`): template list, CRUD, immutability guard (`409` on approved/superseded), evidence add/remove (M09 static SSRF guard `resolve_dns=False`), workflow (`draft → reviewed → approved`), non-destructive `fork`, structured preview, and format export (viewers restricted to exporting `approved` reports only).
- Dashboard KPIs: `total_reports` and `approved_reports` added to `GET /api/v1/dashboard/summary`.

## 3. Frontend (`frontend/src/features/reports/`)
- `ReportsView.tsx` at protected route `#/reports` (`Reporting` group, `React.lazy`, `p2-reports` chunk `23.33 kB`): KPI strip, 16-template create form, section editor (enable/edit/epistemic/Up/Down reorder), detection artifacts panel, evidence ledger (non-clickable defanged IOCs, safe external refs), React JSX SVG preview, workflow controls, blob export download (`URL.revokeObjectURL`), export history table, viewer restrictions.
- Cross-module **"Draft Report"** escalation links added on `IocManagerView`, `ThreatActorsView`, `MalwareView`, `CampaignsView`, `VulnerabilitiesView`, and `CertInView` (`#/reports?context=<type>&id=<id>`).
