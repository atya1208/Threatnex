import { useCallback, useEffect, useRef, useState } from "react";
import { ApiClientError, fetchApiResponse } from "../../lib/apiClient";
import { formatAnalystTimestamp } from "../../lib/timeFormat";
import type {
  HealthLiveResponse,
  HealthReadyResponse,
  SystemConnectivityState,
} from "./types";

interface StatusSnapshot {
  state: SystemConnectivityState;
  backendLabel: string;
  databaseLabel: string;
  live: HealthLiveResponse | null;
  ready: HealthReadyResponse | null;
  detailMessage: string;
  lastCheckedUtc: string | null;
}

const STATE_LABELS: Record<SystemConnectivityState, string> = {
  loading: "Loading",
  connected: "Connected",
  db_not_configured: "Database Not Configured",
  db_unavailable: "Database Unavailable",
  degraded: "Degraded",
  unreachable: "Backend Unreachable",
};

const STATE_BADGE_CLASS: Record<SystemConnectivityState, string> = {
  loading: "status-loading",
  connected: "status-connected",
  db_not_configured: "status-warn",
  db_unavailable: "status-unreachable",
  degraded: "status-warn",
  unreachable: "status-unreachable",
};

function isNetworkFailure(result: PromiseSettledResult<unknown>): boolean {
  return (
    result.status === "rejected" &&
    result.reason instanceof ApiClientError &&
    (result.reason.kind === "network" || result.reason.kind === "timeout")
  );
}

function getWarningMessage(state: SystemConnectivityState): string | null {
  switch (state) {
    case "unreachable":
      return "Backend is unavailable. THREATNEX never displays a healthy state when connectivity fails.";
    case "db_unavailable":
      return "Configured PostgreSQL database is unreachable (HTTP 503). Verify the PostgreSQL service and DATABASE_URL.";
    case "db_not_configured":
      return "PostgreSQL is not configured (DATABASE_URL is empty). Configure backend/.env to enable persistence.";
    case "degraded":
      return "One or more health probes returned an unexpected response. Inspect backend logs for this Request ID.";
    case "loading":
    case "connected":
      return null;
  }
}

export function SystemStatusPanel() {
  const isMountedRef = useRef(true);
  const copyTimerRef = useRef<number | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const [snapshot, setSnapshot] = useState<StatusSnapshot>({
    state: "loading",
    backendLabel: "Checking...",
    databaseLabel: "Checking...",
    live: null,
    ready: null,
    detailMessage: "Checking backend liveness and PostgreSQL readiness...",
    lastCheckedUtc: null,
  });

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      if (copyTimerRef.current !== null) {
        globalThis.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const checkHealth = useCallback(async () => {
    setSnapshot((prev) => ({
      ...prev,
      state: "loading",
      backendLabel: "Checking...",
      databaseLabel: "Checking...",
      detailMessage: "Checking backend liveness and PostgreSQL readiness...",
    }));

    const checkedAt = new Date().toISOString();

    const [liveResult, readyResult] = await Promise.allSettled([
      fetchApiResponse<HealthLiveResponse>("/health/live"),
      fetchApiResponse<HealthReadyResponse>("/health/ready"),
    ]);

    if (!isMountedRef.current) {
      return;
    }

    if (isNetworkFailure(liveResult) && isNetworkFailure(readyResult)) {
      setSnapshot({
        state: "unreachable",
        backendLabel: "Unreachable",
        databaseLabel: "Unknown (Backend Offline)",
        live: null,
        ready: null,
        detailMessage:
          "Cannot connect to the local THREATNEX backend. Verify that Uvicorn is running on 127.0.0.1:8000.",
        lastCheckedUtc: checkedAt,
      });
      return;
    }

    const liveOk =
      liveResult.status === "fulfilled" &&
      liveResult.value.ok &&
      liveResult.value.data?.status === "ok";
    const liveData = liveResult.status === "fulfilled" ? liveResult.value.data : null;

    const readyFulfilled = readyResult.status === "fulfilled" ? readyResult.value : null;
    const readyData = readyFulfilled ? readyFulfilled.data : null;
    const dbStatus = readyData?.database?.status ?? readyData?.checks?.database;

    if (liveOk && readyFulfilled?.ok && readyData?.status === "ready" && dbStatus === "connected") {
      const latency =
        typeof readyData.database?.latency_ms === "number"
          ? ` (${readyData.database.latency_ms} ms)`
          : "";
      setSnapshot({
        state: "connected",
        backendLabel: "Online",
        databaseLabel: `Connected${latency}`,
        live: liveData,
        ready: readyData,
        detailMessage:
          readyData.database?.detail ?? "Backend and PostgreSQL database are healthy.",
        lastCheckedUtc: readyData.timestamp_utc || checkedAt,
      });
      return;
    }

    if (liveOk && readyFulfilled?.ok && dbStatus === "not_configured") {
      setSnapshot({
        state: "db_not_configured",
        backendLabel: "Online",
        databaseLabel: "Not Configured",
        live: liveData,
        ready: readyData,
        detailMessage:
          readyData?.database?.detail ??
          "Backend is online, but DATABASE_URL is not configured yet.",
        lastCheckedUtc: readyData?.timestamp_utc || checkedAt,
      });
      return;
    }

    if (liveOk && dbStatus === "unavailable") {
      setSnapshot({
        state: "db_unavailable",
        backendLabel: "Online",
        databaseLabel: "Unavailable",
        live: liveData,
        ready: readyData,
        detailMessage:
          readyData?.database?.detail ??
          "Backend is online, but the configured PostgreSQL database could not be reached.",
        lastCheckedUtc: readyData?.timestamp_utc || checkedAt,
      });
      return;
    }

    setSnapshot({
      state: "degraded",
      backendLabel: liveOk ? "Online (Partial)" : "Degraded",
      databaseLabel: dbStatus ?? "Unknown",
      live: liveData,
      ready: readyData,
      detailMessage:
        "Backend returned a partial or unexpected readiness response. Inspect API logs.",
      lastCheckedUtc: readyData?.timestamp_utc || liveData?.timestamp_utc || checkedAt,
    });
  }, []);

  useEffect(() => {
    void checkHealth();
  }, [checkHealth]);

  useEffect(() => {
    if (!autoRefresh) {
      return undefined;
    }
    const intervalId = globalThis.setInterval(() => {
      void checkHealth();
    }, 30000);
    return () => {
      globalThis.clearInterval(intervalId);
    };
  }, [autoRefresh, checkHealth]);

  const activeMeta = snapshot.ready ?? snapshot.live;
  const warningMessage = getWarningMessage(snapshot.state);
  const activeRequestId = activeMeta?.request_id ?? null;

  const handleCopyRequestId = useCallback(async () => {
    if (!activeRequestId) {
      return;
    }
    try {
      await navigator.clipboard.writeText(activeRequestId);
      if (isMountedRef.current) {
        setCopyState("copied");
      }
    } catch {
      if (isMountedRef.current) {
        setCopyState("failed");
      }
    }
    if (copyTimerRef.current !== null) {
      globalThis.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = globalThis.setTimeout(() => {
      if (isMountedRef.current) {
        setCopyState("idle");
      }
    }, 2000);
  }, [activeRequestId]);

  return (
    <section className="status-card" aria-labelledby="connectivity-heading">
      <div className="status-header">
        <div>
          <h2 id="connectivity-heading" style={{ margin: 0, fontSize: "1.1rem" }}>
            System &amp; Database Status
          </h2>
          <p style={{ margin: "0.25rem 0 0", color: "var(--text-muted)", fontSize: "0.9rem" }}>
            {snapshot.detailMessage}
          </p>
        </div>

        <span
          role="status"
          aria-live="polite"
          className={`status-badge ${STATE_BADGE_CLASS[snapshot.state]}`}
        >
          {STATE_LABELS[snapshot.state]}
        </span>
      </div>

      {warningMessage && (
        <div
          className={
            snapshot.state === "db_not_configured" || snapshot.state === "degraded"
              ? "warn-box"
              : "error-box"
          }
          role="alert"
        >
          <strong>Status Notice:</strong> {warningMessage}
        </div>
      )}

      <dl className="meta-grid">
        <div className="meta-item">
          <dt>Backend Status</dt>
          <dd>{snapshot.backendLabel}</dd>
        </div>
        <div className="meta-item">
          <dt>Database Status</dt>
          <dd>{snapshot.databaseLabel}</dd>
        </div>
        <div className="meta-item">
          <dt>Application Version</dt>
          <dd>{activeMeta?.version ?? "—"}</dd>
        </div>
        <div className="meta-item">
          <dt>Environment</dt>
          <dd>{activeMeta?.environment ?? "—"}</dd>
        </div>
        <div className="meta-item">
          <dt>Last Health Check (UTC)</dt>
          <dd title={snapshot.lastCheckedUtc ?? undefined}>
            {formatAnalystTimestamp(snapshot.lastCheckedUtc, "UTC")}
          </dd>
        </div>
        <div className="meta-item">
          <dt>Request ID</dt>
          <dd>{activeMeta?.request_id ?? "—"}</dd>
        </div>
      </dl>

      <div className="action-row">
        <button
          type="button"
          className="action-btn"
          onClick={() => void checkHealth()}
          disabled={snapshot.state === "loading"}
          aria-label="Re-check backend and database status"
        >
          {snapshot.state === "loading" ? "Checking..." : "Re-check Status"}
        </button>

        <button
          type="button"
          className={`action-btn action-btn-secondary ${
            autoRefresh ? "action-btn-active" : ""
          }`}
          onClick={() => setAutoRefresh((prev) => !prev)}
          aria-pressed={autoRefresh}
        >
          Auto-refresh (30s): {autoRefresh ? "On" : "Off"}
        </button>

        {activeRequestId && (
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => void handleCopyRequestId()}
            aria-label="Copy current Request ID"
          >
            {copyState === "copied"
              ? "Copied Request ID"
              : copyState === "failed"
                ? "Copy Failed"
                : "Copy Request ID"}
          </button>
        )}
      </div>
    </section>
  );
}
