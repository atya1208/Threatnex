import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

interface NotificationRuleItem {
  id: string;
  name: string;
  event_type: string;
  min_severity: string;
  channel: "in_app" | "webhook_env";
  webhook_url: string | null;
  secret_env_var_name: string | null;
  secret_configured: boolean;
  is_enabled: boolean;
}

interface NotificationItem {
  id: string;
  event_type: string;
  severity: string;
  title: string;
  message: string;
  delivery_status: string;
  created_at: string;
}

interface NotificationsViewProps {
  currentUser: AuthUser;
  csrfToken: string | null;
}

const EVENT_TYPES = [
  "critical_certin",
  "kev_vuln",
  "high_risk_ioc",
  "failing_source",
  "ai_draft_pending",
  "stix_poll_error",
  "correlation_confirmed",
] as const;

export function NotificationsView({ currentUser, csrfToken }: NotificationsViewProps) {
  const apiBase = useMemo(() => getFrontendEnv().apiBaseUrl, []);
  const canMutate = currentUser.role === "analyst" || currentUser.role === "admin";
  const isAdmin = currentUser.role === "admin";

  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [rules, setRules] = useState<NotificationRuleItem[]>([]);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Admin add rule form
  const [ruleName, setRuleName] = useState("");
  const [ruleEvent, setRuleEvent] = useState<string>("critical_certin");
  const [ruleSeverity, setRuleSeverity] = useState<string>("high");
  const [ruleChannel, setRuleChannel] = useState<"in_app" | "webhook_env">("in_app");
  const [ruleWebhookUrl, setRuleWebhookUrl] = useState("");
  const [ruleEnvVar, setRuleEnvVar] = useState("");

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const qs = unreadOnly ? "?unread_only=true" : "";
      const [nRes, rRes] = await Promise.all([
        fetch(`${apiBase}/notifications${qs}`, { credentials: "include" }),
        fetch(`${apiBase}/notifications/rules`, { credentials: "include" }),
      ]);
      if (!nRes.ok) {
        throw new Error(`Failed to load notifications (HTTP ${nRes.status}).`);
      }
      setNotifications((await nRes.json()) as NotificationItem[]);
      if (rRes.ok) {
        setRules((await rRes.json()) as NotificationRuleItem[]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load notifications.");
    } finally {
      setLoading(false);
    }
  }, [apiBase, unreadOnly]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleEvaluate = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/notifications/evaluate`, {
        method: "POST",
        credentials: "include",
        headers: { ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}) },
      });
      if (!res.ok) throw new Error(`Evaluation failed (HTTP ${res.status}).`);
      const data = (await res.json()) as {
        rules_evaluated: number;
        notifications_created: number;
        webhooks_sent?: number;
      };
      const webhookNote =
        typeof data.webhooks_sent === "number"
          ? `; delivered ${data.webhooks_sent} webhook(s)`
          : "";
      setNotice(
        `Evaluated ${data.rules_evaluated} rule(s); created ${data.notifications_created} notification(s)${webhookNote}.`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Evaluation failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleMarkRead = async (id: string) => {
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/notifications/${id}/read`, {
        method: "PATCH",
        credentials: "include",
        headers: { ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}) },
      });
      if (!res.ok) throw new Error(`Mark read failed (HTTP ${res.status}).`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Mark read failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleMarkAllRead = async () => {
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/notifications/mark-all-read`, {
        method: "POST",
        credentials: "include",
        headers: { ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}) },
      });
      if (!res.ok) throw new Error(`Mark all read failed (HTTP ${res.status}).`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Mark all read failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleCreateRule = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${apiBase}/notifications/rules`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          name: ruleName.trim(),
          event_type: ruleEvent,
          min_severity: ruleSeverity,
          channel: ruleChannel,
          webhook_url: ruleChannel === "webhook_env" ? ruleWebhookUrl.trim() : null,
          secret_env_var_name: ruleChannel === "webhook_env" ? ruleEnvVar.trim() || null : null,
          is_enabled: true,
        }),
      });
      if (!res.ok) throw new Error(`Create rule failed (HTTP ${res.status}).`);
      setRuleName("");
      setRuleWebhookUrl("");
      setRuleEnvVar("");
      setNotice("Notification rule created.");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Create rule failed.");
    } finally {
      setBusy(false);
    }
  };

  const unreadCount = notifications.filter((n) => n.delivery_status === "in_app_unread").length;

  return (
    <section className="panel" aria-label="Notification Engine">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Notification Engine (M43)</h2>
          <p className="panel-subtitle">
            In-app and HMAC-signed webhook alerts driven by real CTI conditions.
          </p>
        </div>
        <div className="action-row">
          <span className="tiny-pill">Unread: {unreadCount}</span>
          <label className="tiny-pill">
            <input
              type="checkbox"
              checked={unreadOnly}
              onChange={(e) => setUnreadOnly(e.target.checked)}
            />{" "}
            Unread only
          </label>
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            disabled={busy}
            onClick={() => void handleMarkAllRead()}
          >
            Mark All Read
          </button>
          {canMutate && (
            <button
              type="button"
              className="action-btn action-btn-compact"
              disabled={busy}
              onClick={() => void handleEvaluate()}
            >
              Run Evaluation
            </button>
          )}
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void loadAll()} />}
      {notice && (
        <div className="status-card" role="status">
          {notice}
        </div>
      )}

      {loading ? (
        <LoadingSkeleton label="Loading notifications and rules..." />
      ) : (
        <>
          <div className="sub-card">
            <h3 className="sub-card-title">Alerts ({notifications.length})</h3>
            {notifications.length === 0 ? (
              <EmptyState
                title="No notifications"
                description="Run Evaluation to check live CTI alerts against enabled rules."
              />
            ) : (
              <div className="stack-list">
                {notifications.map((n) => (
                  <article key={n.id} className="sub-card">
                    <div className="sub-card-header">
                      <div className="action-row">
                        <span className="tiny-pill">{n.severity}</span>
                        <span className="tiny-pill tiny-pill-muted">{n.event_type}</span>
                        <span className="tiny-pill tiny-pill-muted">{n.delivery_status}</span>
                      </div>
                      {n.delivery_status === "in_app_unread" && (
                        <button
                          type="button"
                          className="action-btn action-btn-secondary action-btn-compact"
                          disabled={busy}
                          onClick={() => void handleMarkRead(n.id)}
                        >
                          Mark Read
                        </button>
                      )}
                    </div>
                    <strong>{n.title}</strong>
                    <p className="muted-line">{n.message}</p>
                  </article>
                ))}
              </div>
            )}
          </div>

          <div className="sub-card">
            <h3 className="sub-card-title">Notification Rules ({rules.length})</h3>
            {rules.map((r) => (
              <div key={r.id} className="revision-item">
                <div className="action-row">
                  <strong>{r.name}</strong>
                  <span className="tiny-pill">{r.event_type}</span>
                  <span className="tiny-pill tiny-pill-muted">{r.min_severity}</span>
                  <span className="tiny-pill tiny-pill-muted">{r.channel}</span>
                  <span className="tiny-pill tiny-pill-muted">
                    {r.secret_configured ? "secret_configured" : "secret_missing"}
                  </span>
                </div>
              </div>
            ))}

            {isAdmin && (
              <form className="sub-card" onSubmit={(e) => void handleCreateRule(e)}>
                <h4 className="sub-card-title">Add Notification Rule</h4>
                <div className="meta-grid">
                  <label>
                    Rule Name
                    <input
                      type="text"
                      required
                      value={ruleName}
                      onChange={(e) => setRuleName(e.target.value)}
                      placeholder="Critical CERT-In Alert"
                    />
                  </label>
                  <label>
                    Event Type
                    <select value={ruleEvent} onChange={(e) => setRuleEvent(e.target.value)}>
                      {EVENT_TYPES.map((ev) => (
                        <option key={ev} value={ev}>
                          {ev}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    Min Severity
                    <select value={ruleSeverity} onChange={(e) => setRuleSeverity(e.target.value)}>
                      <option value="info">info</option>
                      <option value="low">low</option>
                      <option value="medium">medium</option>
                      <option value="high">high</option>
                      <option value="critical">critical</option>
                    </select>
                  </label>
                  <label>
                    Channel
                    <select
                      value={ruleChannel}
                      onChange={(e) => setRuleChannel(e.target.value as "in_app" | "webhook_env")}
                    >
                      <option value="in_app">in_app</option>
                      <option value="webhook_env">webhook_env</option>
                    </select>
                  </label>
                  {ruleChannel === "webhook_env" && (
                    <>
                      <label>
                        HTTPS Webhook URL
                        <input
                          type="url"
                          required
                          value={ruleWebhookUrl}
                          onChange={(e) => setRuleWebhookUrl(e.target.value)}
                        />
                      </label>
                      <label>
                        HMAC Secret Env Var Name
                        <input
                          type="text"
                          value={ruleEnvVar}
                          onChange={(e) => setRuleEnvVar(e.target.value)}
                          placeholder="WEBHOOK_HMAC_SECRET"
                        />
                      </label>
                    </>
                  )}
                </div>
                <div className="action-row">
                  <button type="submit" className="action-btn" disabled={busy}>
                    Add Rule
                  </button>
                </div>
              </form>
            )}
          </div>
        </>
      )}
    </section>
  );
}
