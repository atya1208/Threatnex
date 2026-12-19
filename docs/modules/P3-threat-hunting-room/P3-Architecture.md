# P3 — Threat Hunting Room Architecture (`M05 + M30–M35 + M18/M08`)

- **Branch:** `feat/p3-threat-hunting-room` (stacked on `feat/p2-report-studio-export` @ `d1b8445`)
- **Migration:** `20261219_0025_threat_hunting_room.py` (`TABLE_COUNT: 37 -> 43`)
- **Dependencies added:** Zero new Python or npm dependencies (native interactive React SVG graph)

## Database Schema (Strictly Org-Private `FORCE RLS`)
- **`intelligence_bookmarks` (M18 additive preservation hooks):** `is_preserved`, `retention_hold_reason`, `preserved_by_user_id` (`ON DELETE SET NULL`), `preserved_at`, `expires_at` (`RLS=(True, True)` preserved).
- **`hunt_cases` (M30):** `case_code`, `title`, `hypothesis`, `summary`, `status` (`open|active|monitoring|closed`), `priority`, `classification` (TLP), `tags`, `detection_artifacts` (JSONB YARA/Sigma/Snort/query plain-text notes), `is_preserved`, `cloned_from_case_id`.
- **`hunt_nodes` (M31):** Typed graph nodes (`ioc`, `domain`, `ip`, `asn`, `certificate`, `url`, `hash`, `email`, `threat_actor`, `malware`, `campaign`, `vulnerability`, `certin_advisory`, `intel_item`, `custom_artifact`) with optional FKs to M12–M27 entities, defanged text value, provenance, confidence, and epistemic label.
- **`hunt_edges` (M31):** Directed relationships between nodes with explicit `is_hypothesis` flag (solid slate line for source-backed links vs dashed amber line for analyst hypotheses), provenance, and epistemic label.
- **`hunt_evidence` (M32):** Immutable-style evidence entries attached to cases/nodes with `collection_method`, `defanged_indicator`, `observed_at`, `is_preserved`, and `retention_hold_reason`.
- **`hunt_timeline_events` (M35):** Monotonic `step_number` ledger driving deterministic replay (`case_created`, `status_changed`, `case_cloned`, `node_added`, `edge_added`, `pivot_executed`, `pivot_manual`, `pivot_unavailable`, `evidence_added`, `analyst_note`, `decision`).
- **`retention_policies` (M18/M08 hooks):** Org-level retention hours (`transient_noise` default `48h`), `auto_cleanup_enabled` (`False`), `protect_case_evidence` (`True`), `protect_report_linked` (`True`).

## Backend Module (`backend/app/modules/hunting/`)
- `schemas.py` — Strict Pydantic v2 DTOs (`extra="forbid"`).
- `pivots.py` — Offline deterministic local DB pivot across M12–M27 (`pivot_unavailable` explicitly records missing enrichment/risk without assuming benign) + `build_recommended_next_steps` (always labeled `hypothesis`).
- `retention.py` — Policy listing/upsert (`DEFAULT_POLICIES`, `48h` `transient_noise`) and non-destructive `run_retention_dry_run` (`deleted_count=0`, skips preserved bookmarks, report-linked bookmarks, preserved cases, and preserved evidence).
- `service.py` — Case CRUD, clone (remapping node/edge UUIDs), manual offline pivots, edges (rejecting self-loops with `422`), SSRF-checked `reference_url` (`resolve_dns=False`), bookmark preservation, and deterministic `build_replay_steps`.
- `router.py` — Mounted under `/api/v1/hunting` with CSRF on all mutations, `INTEL_READ` / `CASES_MANAGE` / admin-only `AUDIT_READ` retention controls, and redacted audit events.
- **Cross-module bridges:** `reports/autopopulate.py` (`context_type="hunt_case"` populates M36 drafts with defanged nodes, `HYPOTHESIS` vs source-backed edges, and `E-01+` evidence citations) + `dashboard/router.py` (`total_hunt_cases`, `active_hunt_cases`).

## Frontend (`frontend/src/features/hunting/`)
- **`HuntGraphCanvas.tsx`** — Native React SVG radial graph with zoom/pan/reset, node selection, edge-type filter chips, solid vs dashed amber (`data-edge-hypothesis`) edges, directional arrows, progressive `60`-node truncation cap notice, and keyboard-accessible node list fallback.
- **`HuntingRoomView.tsx`** — 4-panel workbench (`#/hunting-room`): Left Rail (search/status filters, case list, create form with clearable entity seed pill, admin retention dry-run), Center SVG Graph, Right Node Inspector (non-clickable defanged IOC, local pivot, offline manual hypothesis pivot, recommended next steps), Bottom Drawer (`Timeline`, `Evidence`, `Artifacts`, `Replay` scrubber), plus header `Clone Hunt`, `Preserve`, `Close/Reopen`, `Export JSON`, and `Create Report from Hunt`.
- **Escalation buttons:** Compact `Open in Hunting Room` buttons added to `IocManagerView`, `ThreatActorsView`, `MalwareView`, `CampaignsView`, `VulnerabilitiesView`, and `CertInView`.
- **Lazy chunk:** `p3-hunting` manual chunk in `vite.config.ts` (`24.65 kB` / `6.84 kB` gzip).
