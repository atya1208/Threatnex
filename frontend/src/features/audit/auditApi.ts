import { getFrontendEnv } from "../../lib/env";
import type { AuditLogFilters, AuditLogPage } from "./types";

export class AuditApiError extends Error {
  public readonly statusCode?: number;
  public readonly code?: string;

  constructor(message: string, statusCode?: number, code?: string) {
    super(message);
    this.name = "AuditApiError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export async function fetchAuditLogs(filters: AuditLogFilters = {}): Promise<AuditLogPage> {
  const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
  const params = new URLSearchParams();
  if (filters.action?.trim()) params.set("action", filters.action.trim());
  if (filters.actor_user_id?.trim()) params.set("actor_user_id", filters.actor_user_id.trim());
  if (filters.target_type?.trim()) params.set("target_type", filters.target_type.trim());
  if (filters.target_id?.trim()) params.set("target_id", filters.target_id.trim());
  if (filters.date_from?.trim()) params.set("date_from", filters.date_from.trim());
  if (filters.date_to?.trim()) params.set("date_to", filters.date_to.trim());
  params.set("limit", String(filters.limit ?? 25));
  params.set("offset", String(filters.offset ?? 0));

  const controller = new AbortController();
  const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

  try {
    const response = await globalThis.fetch(`${apiBaseUrl}/audit?${params.toString()}`, {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "include",
      signal: controller.signal,
    });

    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }

    if (!response.ok) {
      const errObj = body as { error?: { code?: string; message?: string }; detail?: string } | null;
      const msg =
        errObj?.error?.message ??
        (typeof errObj?.detail === "string"
          ? errObj.detail
          : `Request failed (HTTP ${response.status}).`);
      throw new AuditApiError(msg, response.status, errObj?.error?.code);
    }

    return body as AuditLogPage;
  } catch (err: unknown) {
    if (err instanceof AuditApiError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new AuditApiError("Audit log request timed out.");
    }
    throw new AuditApiError("Unable to reach the THREATNEX audit log endpoint.");
  } finally {
    globalThis.clearTimeout(timeoutId);
  }
}
