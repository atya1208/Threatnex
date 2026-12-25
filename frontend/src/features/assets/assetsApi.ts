import { orgApiRequest } from "../../lib/orgApi";

export interface AssetItem {
  id: string;
  asset_code: string;
  asset_type: string;
  value: string;
  normalized_value: string;
  criticality?: string;
  geo_tier?: "P1_INDIA" | "P2_NEIGHBOURS" | "P3_GLOBAL";
}

export interface WatchlistHitItem {
  id: string;
  asset_id: string;
  source_type: string;
  source_id: string;
  matched_term: string;
  geo_tier: "P1_INDIA" | "P2_NEIGHBOURS" | "P3_GLOBAL";
  triage_status: "new" | "triaging" | "escalated" | "dismissed";
  assigned_user_id?: string | null;
  linked_hunt_case_id?: string | null;
  age_hours?: number;
  sla_target_hours?: number;
  is_stale?: boolean;
  created_at: string;
}

export interface TriageQueueSummary {
  total: number;
  new_count: number;
  triaging_count: number;
  escalated_count: number;
  dismissed_count: number;
  stale_count: number;
  p1_india_count: number;
  p2_neighbours_count: number;
  p3_global_count: number;
}

export interface PromoteHitResult {
  hit_id: string;
  hunt_case_id: string;
  case_code: string;
  created: boolean;
  reused: boolean;
  triage_status: string;
}

export interface AssetMatchResponse {
  matches: Array<{ asset_id: string; asset_code: string; matched_value: string }>;
}

export const assetsApi = {
  list: () => orgApiRequest<AssetItem[]>("/assets"),
  hits: (params?: string) =>
    orgApiRequest<WatchlistHitItem[]>(`/assets/hits${params ? `?${params}` : ""}`),
  hitsSummary: () => orgApiRequest<TriageQueueSummary>("/assets/hits/summary"),
  updateHit: (
    hitId: string,
    payload: { triage_status?: string; assigned_user_id?: string | null; unassign?: boolean },
    csrfToken?: string | null
  ) =>
    orgApiRequest<WatchlistHitItem>(`/assets/hits/${encodeURIComponent(hitId)}`, {
      method: "PATCH",
      body: payload,
      csrfToken,
    }),
  promoteHitToHunt: (
    hitId: string,
    payload: { existing_hunt_case_id?: string | null; reuse_existing?: boolean } = {},
    csrfToken?: string | null
  ) =>
    orgApiRequest<PromoteHitResult>(
      `/assets/hits/${encodeURIComponent(hitId)}/promote-to-hunt`,
      { method: "POST", body: payload, csrfToken }
    ),
  create: (
    payload: {
      asset_code: string;
      asset_type: string;
      value: string;
      criticality?: string;
      geo_tier?: string;
    },
    csrfToken?: string | null
  ) => orgApiRequest<AssetItem>("/assets", { method: "POST", body: payload, csrfToken }),
  match: (values: string[], csrfToken?: string | null) =>
    orgApiRequest<AssetMatchResponse>("/assets/match", { method: "POST", body: { values }, csrfToken }),
  remove: (id: string, csrfToken?: string | null) =>
    orgApiRequest<void>("/assets/" + id, { method: "DELETE", csrfToken }),
};
