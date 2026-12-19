# THREATNEX — M22 Change Log

## `feat/m22-ioc-enrichment` (stacked on `feat/m21-ioc-validation-classification` @ `1d728d1`)

### Added
- `backend/alembic/versions/20261219_0017_ioc_enrichment.py` — org-private `ioc_enrichment_records` and `ioc_enrichment_runs` tables with short-named `ck_*` checks, lookup indexes, and `ENABLE` + `FORCE ROW LEVEL SECURITY`.
- `backend/app/modules/enrichment/{__init__.py, providers.py, schemas.py, service.py, router.py}` — 5 allowlisted zero-key passive providers (`dns_doh`, `reverse_dns`, `rdap`, `asn_geo_cymru`, `tls_ct_crtsh`), SSRF-guarded manual redirect fetcher (`max 2 hops`, `8s` timeout, `1 MiB` cap), OPSEC non-routable IP & hash short-circuits, `24h` TTL cache, and `/api/v1/enrichment/*` endpoints.
- `frontend/src/features/enrichment/EnrichmentView.tsx` — `#/enrichment` workbench with provider catalog, IOC selector, provider checkboxes, `Force refresh`, Data Integrity Notice banner, non-clickable result rendering, and run history.
- `backend/tests/test_enrichment.py` (`6` `httpx.MockTransport` tests) and `frontend/tests/EnrichmentView.test.tsx` (`3` Vitest tests).
- `docs/modules/M22-ioc-enrichment-engine/{M22-Architecture.md, M22-Testing-Report.md, M22-Change-Log.md, M22-Learning-Notes-Hinglish.md}`.

### Changed
- `backend/app/db/models.py` & `backend/app/db/__init__.py` — added and exported `IOCEnrichmentRecord` and `IOCEnrichmentRun`.
- `backend/app/api/v1/router.py` — mounted `enrichment_router`.
- `backend/app/modules/dashboard/router.py` & `frontend/src/features/dashboard/DashboardView.tsx` — added `enriched_iocs` and `enrichment_failures` KPIs.
- `frontend/src/features/iocs/IocManagerView.tsx` — added `Enrich` shortcut navigating to `#/enrichment?ioc=<id>`.
- `frontend/src/app/App.tsx` — added `#/enrichment` protected route, hash query stripping in `parseRouteFromHash()`, updated pill to `Phase 3 Active · M01–M22 (v0.2.2)`, and footer noting `M23+` paused.
- `backend/tests/{test_database.py, test_system_schema.py, test_dashboard_and_settings.py}` & `frontend/tests/DashboardView.test.tsx` — updated for head `20261219_0017` (`17` revisions, `23` tables) and new KPIs.
- `docs/ROADMAP-STATUS.md` — recorded M22 as `COMPLETE` and advanced next module to `M23 (Reputation & Risk Assessment)`.
