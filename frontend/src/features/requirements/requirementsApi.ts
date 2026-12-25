import { orgApiRequest } from "../../lib/orgApi";

export interface RequirementItem {
  id: string;
  code: string;
  title: string;
  requirement_type: string;
  priority: string;
  status: string;
  owner?: string | null;
  notes?: string | null;
  geo_tier?: "P1_INDIA" | "P2_NEIGHBOURS" | "P3_GLOBAL";
  linked_hunt_case_id?: string | null;
  linked_report_id?: string | null;
}

export interface RequirementSummary {
  total: number;
  open: number;
  in_progress: number;
  fulfilled: number;
  p1_india_count?: number;
  p2_neighbours_count?: number;
  p3_global_count?: number;
}

export const requirementsApi = {
  summary: () => orgApiRequest<RequirementSummary>("/requirements/summary"),
  list: () => orgApiRequest<{ items?: RequirementItem[] } | RequirementItem[]>("/requirements"),
  create: (payload: Partial<RequirementItem>, csrfToken?: string | null) =>
    orgApiRequest<RequirementItem>("/requirements", { method: "POST", body: payload, csrfToken }),
  update: (id: string, payload: Partial<RequirementItem>, csrfToken?: string | null) =>
    orgApiRequest<RequirementItem>(`/requirements/${id}`, { method: "PATCH", body: payload, csrfToken }),
  remove: (id: string, csrfToken?: string | null) =>
    orgApiRequest<void>(`/requirements/${id}`, { method: "DELETE", csrfToken }),
};
