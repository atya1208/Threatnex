import { orgApiRequest } from "../../lib/orgApi";

export interface HuntQueueItem {
  id: string;
  queue_code: string;
  title: string;
  artifact_type: string;
  artifact_value: string;
  status: string;
}

export interface HuntSearchItem {
  id: string;
  hunt_case_id: string;
  platform: string;
  query_text: string;
}

export interface HuntDecision {
  hunt_case_id: string;
  verdict: string;
  rationale: string;
}

export const huntingV2Api = {
  pivotRules: () => orgApiRequest<unknown>("/hunting/pivot-rules"),
  queue: () => orgApiRequest<HuntQueueItem[]>("/hunting/queue"),
  addQueueItem: (
    payload: { queue_code: string; title: string; artifact_type: string; artifact_value: string },
    csrfToken?: string | null
  ) => orgApiRequest<HuntQueueItem>("/hunting/queue", { method: "POST", body: payload, csrfToken }),
  promoteQueueItem: (id: string, csrfToken?: string | null) =>
    orgApiRequest<{ case_id?: string }>(`/hunting/queue/${id}/promote`, { method: "POST", csrfToken }),
  searches: (caseId: string) => orgApiRequest<HuntSearchItem[]>(`/hunting/cases/${caseId}/searches`),
  addSearch: (caseId: string, platform: string, queryText: string, csrfToken?: string | null) =>
    orgApiRequest<HuntSearchItem>(`/hunting/cases/${caseId}/searches`, {
      method: "POST",
      body: { platform, query_text: queryText },
      csrfToken,
    }),
  getDecision: (caseId: string) => orgApiRequest<HuntDecision>(`/hunting/cases/${caseId}/decision`),
  putDecision: (caseId: string, verdict: string, rationale: string, csrfToken?: string | null) =>
    orgApiRequest<HuntDecision>(`/hunting/cases/${caseId}/decision`, {
      method: "PUT",
      body: { verdict, rationale },
      csrfToken,
    }),
};
