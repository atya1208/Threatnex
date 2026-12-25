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
  created_at: string;
}

export interface AssetMatchResponse {
  matches: Array<{ asset_id: string; asset_code: string; matched_value: string }>;
}

export const assetsApi = {
  list: () => orgApiRequest<AssetItem[]>("/assets"),
  hits: () => orgApiRequest<WatchlistHitItem[]>("/assets/hits"),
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
