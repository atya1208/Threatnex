# M42 & M43 — Advanced Analytics & Notification Engine: Change Log

## `2026-12-20` — Initial M42–M43 Implementation (`feat/m42-m43-analytics-notifications`)
- Added `backend/alembic/versions/20261219_0032_analytics_notifications.py` (`TABLE_COUNT: 55 -> 57`) creating `notification_rules` and `notifications` with strict org-private `FORCE RLS`.
- Added `NotificationRule` and `Notification` in `backend/app/db/models.py` and exported in `backend/app/db/__init__.py`.
- Added `backend/app/modules/analytics/` and `backend/app/modules/notifications/`, mounted at `/api/v1/analytics` and `/api/v1/notifications`.
- Added `unread_notifications` KPI in `backend/app/modules/dashboard/router.py` and `frontend/src/features/dashboard/DashboardView.tsx`.
- Added `AnalyticsView.tsx` (`#/analytics`, `p6-analytics`) and `NotificationsView.tsx` (`#/notifications`, `p6-notifications`).
- Added `backend/tests/test_analytics_notifications.py` and `frontend/tests/AnalyticsNotificationsView.test.tsx`; updated regression suites for head `20261219_0032` (`32` revisions, `57` tables).
