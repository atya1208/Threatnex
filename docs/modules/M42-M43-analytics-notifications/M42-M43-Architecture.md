# M42 & M43 — Advanced Analytics & Notification Engine: Architecture Brief

| Field | Value |
| :--- | :--- |
| **Modules** | M42 (Advanced Analytics) & M43 (Notification Engine) (`P6.5`) |
| **Branch** | `feat/m42-m43-analytics-notifications` (stacked on `feat/m40-m41-stix-taxii` @ `e5ebc81`) |
| **Migration** | `20261219_0032_analytics_notifications.py` (`TABLE_COUNT: 55 -> 57`) |
| **Dependencies** | Zero new Python or npm dependencies (native SVG charts; zero Chart.js/Recharts/Redis/SMTP paid services) |

## 1. Database Schema (`20261219_0032`)
Both tables enforce strict org-private `ENABLE` + `FORCE ROW LEVEL SECURITY` (`*_tenant_isolation`, `FOR ALL`):
- **`notification_rules`**: `name`, `event_type` (`critical_certin|kev_vuln|high_risk_ioc|failing_source|ai_draft_pending|stix_poll_error|correlation_confirmed`), `min_severity` (`info|low|medium|high|critical`), `channel` (`in_app|webhook_env`), `webhook_url` (HTTPS + M09 SSRF guard), `secret_env_var_name` (uppercase env-var ref only), `is_enabled`.
- **`notifications`**: `rule_id` (`ON DELETE SET NULL`), `event_type`, `severity`, `title`, `message` (defanged IOCs only), `entity_type`, `entity_id`, `delivery_status` (`in_app_unread|in_app_read|webhook_sent|webhook_failed`), `read_at`, `read_by_user_id`.

## 2. Backend Modules
- **M42 Analytics (`backend/app/modules/analytics/router.py`, `/api/v1/analytics`):**
  - `GET /overview?window_days=7|30|90`: Real org-scoped aggregations (daily intake trend, IOC type/severity, Admiralty A–F reliability, top ATT&CK techniques, report/hunt/AI breakdowns).
  - `GET /export.csv`: Formula-injection-safe CSV export via `neutralize_csv_cell`.
- **M43 Notifications (`backend/app/modules/notifications/`, `/api/v1/notifications`):**
  - `GET/POST/PATCH/DELETE /rules` (admin-only write, CSRF, SSRF guard, env-var ref validation).
  - `POST /evaluate`: Idempotently evaluates enabled rules against live conditions; supports HMAC-SHA256 signed webhook delivery (`X-THREATNEX-Signature`).
  - `GET ""`, `PATCH /{id}/read`, `POST /mark-all-read`.
- **Dashboard Hook**: `unread_notifications` KPI.

## 3. Frontend (`AnalyticsView.tsx`, `NotificationsView.tsx`)
- Lazy routes `#/analytics` (`p6-analytics` chunk) and `#/notifications` (`p6-notifications` chunk), automatically indexed in Ctrl+K `CommandPalette`.
- Pure React SVG trend & Admiralty bar charts, safe CSV export link, unread badge/filter, Mark Read / Mark All Read, Run Evaluation (`viewer`-hidden), and admin Notification Rules panel (zero password/API-key inputs).
