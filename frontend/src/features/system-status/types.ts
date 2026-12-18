export interface HealthLiveResponse {
  app: string;
  version: string;
  environment: string;
  status: string;
  timestamp_utc: string;
  request_id: string;
}

export type DatabaseHealthState = "connected" | "not_configured" | "unavailable";

export interface DatabaseHealthDetails {
  configured: boolean;
  status: DatabaseHealthState;
  latency_ms: number | null;
  detail: string;
}

export interface HealthReadyResponse {
  app: string;
  version: string;
  environment: string;
  status: string;
  checks: {
    config: string;
    database: string;
  };
  database?: DatabaseHealthDetails;
  timestamp_utc: string;
  request_id: string;
}

export type SystemConnectivityState =
  | "loading"
  | "connected"
  | "db_not_configured"
  | "db_unavailable"
  | "degraded"
  | "unreachable";
