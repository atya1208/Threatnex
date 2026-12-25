import { orgApiRequest } from "../../lib/orgApi";

export interface HandoverItem {
  id: string;
  handover_code: string;
  shift_label: string;
  summary: string;
  signed_off_at?: string | null;
}

export const handoversApi = {
  list: () => orgApiRequest<HandoverItem[]>("/handovers"),
  create: (payload: { handover_code: string; shift_label: string; summary: string }, csrfToken?: string | null) =>
    orgApiRequest<HandoverItem>("/handovers", { method: "POST", body: payload, csrfToken }),
  signOff: (id: string, csrfToken?: string | null) =>
    orgApiRequest<HandoverItem>(`/handovers/${id}/sign-off`, { method: "POST", csrfToken }),
};
