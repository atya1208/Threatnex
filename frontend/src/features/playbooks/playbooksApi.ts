import { orgApiRequest } from "../../lib/orgApi";

export interface PlaybookItem {
  id: string;
  playbook_code: string;
  title: string;
  artifact_type: string;
  goal: string;
}

export interface PlaybookRunItem {
  id: string;
  playbook_id: string;
  target_value: string;
  status: string;
}

export const playbooksApi = {
  presets: () => orgApiRequest<unknown>("/playbooks/presets"),
  seedPresets: (csrfToken?: string | null) =>
    orgApiRequest<unknown>("/playbooks/presets/seed", { method: "POST", csrfToken }),
  list: () => orgApiRequest<PlaybookItem[]>("/playbooks"),
  create: (payload: Partial<PlaybookItem>, csrfToken?: string | null) =>
    orgApiRequest<PlaybookItem>("/playbooks", { method: "POST", body: payload, csrfToken }),
  runs: () => orgApiRequest<PlaybookRunItem[]>("/playbooks/runs"),
  startRun: (playbookId: string, targetValue: string, csrfToken?: string | null) =>
    orgApiRequest<PlaybookRunItem>(`/playbooks/${playbookId}/runs`, {
      method: "POST",
      body: { target_value: targetValue },
      csrfToken,
    }),
  updateRun: (runId: string, status: string, csrfToken?: string | null) =>
    orgApiRequest<PlaybookRunItem>(`/playbooks/runs/${runId}`, {
      method: "PATCH",
      body: { status },
      csrfToken,
    }),
};
