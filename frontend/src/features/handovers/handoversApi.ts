import { orgApiRequest } from "../../lib/orgApi";

export interface HandoverItem {
  id: string;
  handover_code: string;
  shift_label: string;
  summary: string;
  status?: "draft" | "signed_off";
  carried_over_from_id?: string | null;
  geo_tier_summary?: Record<string, number>;
  signed_off_at?: string | null;
}

export const handoversApi = {
  list: () => orgApiRequest<HandoverItem[]>("/handovers"),
  create: (
    payload: { handover_code: string; shift_label: string; summary: string },
    csrfToken?: string | null
  ) => orgApiRequest<HandoverItem>("/handovers", { method: "POST", body: payload, csrfToken }),
  carryover: (payload: { force_new?: boolean } = {}, csrfToken?: string | null) =>
    orgApiRequest<HandoverItem>("/handovers/carryover", { method: "POST", body: payload, csrfToken }),
  signOff: (id: string, csrfToken?: string | null) =>
    orgApiRequest<HandoverItem>(`/handovers/${id}/sign-off`, { method: "POST", csrfToken }),
};
